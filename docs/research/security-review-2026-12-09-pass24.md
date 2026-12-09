# Security review, pass 24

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

A second reading, of the branch as first written, asked again:

6. Does a value in a tenant's own file take anything from the other tenants?
7. Does an expired session of a quiet proxy hold its place against the others, and for how long?
8. Can the default shares add up to more than a total, with overrides or with many tenants?
9. Is a share made before the shares are set ever larger than the tenant's own cap?
10. Can an operator tell which bound refused a session, and see each tenant's share?
11. Whom does the whole protect from whom?

A third reading, of the fixes, asked:

12. Can a tenant's own files make a later start of the whole server fail?
13. Are the totals the fit check uses those of the pools in force?

Each rule got a test, and each was checked by breaking it in the smallest way and seeing a named test fail (table below). Fourteen findings, numbered SR-193 to SR-206. Ten are fixed on this branch; four are accepted.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 (SR-199, SR-205) | 0 | 0 |
| Low | 4 | 4 (SR-193, SR-200 to SR-202) | 0 | 0 |
| Info | 8 | 4 (SR-194, SR-195, SR-203, SR-206) | 0 | 4 (SR-196 to SR-198, SR-204) |
| **Total** | **14** | **10** | **0** | **4** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-193 | Low | `tenancy::proxy::mount` | Every tenant's proxy had the whole `[proxy] max_sessions` | Fixed: a share per tenant, inside a total for all tenants, inside the whole |
| SR-194 | Info | `[tenancy]` | A per-tenant cap could not be set by the platform; an override that named no tenant would have done nothing | Fixed: `[tenancy.overrides.<tenant>]`, checked at start |
| SR-195 | Info | `TenantCaps::in_force` | Default shares ignored the shares set by hand, so the two could add up to more than the tenants' total | Fixed: a default share is also at most an even part of what the shares set by hand leave |
| SR-196 | Info | `session_shares` | A rebuilt tenant's old proxy holds its sessions' places until it is dropped | Accepted |
| SR-197 | Info | `[tenancy.overrides]` | Overrides are read at start only | Accepted |
| SR-198 | Info | `[tenancy.overrides]` | `max_live_leases` and `max_pending_approvals` overrides have no upper bound | Accepted |
| SR-199 | Medium | `tenancy::spec::tenant_caps` | A tenant's own `[limits]` value counted as a share set by hand, so one tenant could take the tenants' total of four pools | Fixed: only the platform sets a share; a tenant's value bounds its own share only |
| SR-200 | Low | `attenuo_proxy::SessionRegistry` | A quiet proxy's expired sessions held their places in the shared pools with no bound in time | Fixed: every proxy's sessions are swept at each run of the lease maintenance timer |
| SR-201 | Low | `TenantCaps::in_force_among` | Default shares could still add up to more than a total: overrides that left no place, or more tenants than places | Fixed: checked at start (refused) and at each tenants reload; what is counted changed with SR-205 |
| SR-202 | Low | `SessionShares::share_of` | A share made before the shares were set took the default size, above a lower cap of the tenant; before any default, an even part of the total | Fixed: the smaller of the default and the tenant's cap; 1 before any default |
| SR-203 | Info | proxy refusal log | A refused session's log line did not say which bound refused it, and no gauge showed a tenant's share | Fixed: `bound` in the log line; `tenant_session_share_held` and `tenant_session_share_most` |
| SR-204 | Info | `session_shares` | The default tenant can bind the whole of `[proxy] max_sessions` | Accepted: as for the in-flight cap |
| SR-205 | Medium | `TenancyAtStart::prepare` | Whether the default shares fit depended on what tenants' own files said, so tenants could make the next start of the whole server fail | Fixed: every tenant directory counted at the platform's value |
| SR-206 | Info | `config::Unfit` | The refusal's text had runs of spaces in it | Fixed |

## Findings

### SR-193: each tenant's proxy had the whole of `[proxy] max_sessions` (Low, fixed)

- **What it was.** Each tenant has a proxy of its own, and each proxy's session table was bounded by `[proxy] max_sessions` alone (100000 by default). The tenants could not refuse each other (the tables were apart), but the server's session tables together could hold the number of tenants times `max_sessions`, so memory grew with the tenants and nothing held one tenant to a part of it.
- **Fix.** With tenancy on every binding takes a place in pools (`attenuo_proxy::SessionPool`): the tenant's share, inside the tenants' total (`[proxy] max_sessions` less one eighth, at least 1 less), inside the whole (`[proxy] max_sessions`), which the default tenant's proxy counts in too. A place is taken in every pool of the chain or in none, and a refusal is the answer of a full table, `503 session_registry_full`, with the upstream's new session ended there, as before. The share is `[tenancy] max_sessions`, an override, or by default an even part of the total. So one tenant at its share is refused alone, the tenants together leave the reserve to the default tenant, and the whole holds for all.
- **Places.** Each binding keeps its place as a guard (`SessionPlace`) in its registry entry, so removing the entry, its expiry (swept by a later bind or found by a check), dropping the proxy and unwinding a panic each give the place back, in every pool, exactly once. A count is changed only under its pool's lock and is never lowered below zero. A refused bind holds nothing in any pool. The registry's own lock goes on after a panic, as before.
- **A share that changes.** The share is kept by the tenant's name (`SessionShares`), so the old and the new proxy of a rebuilt tenant count in one share: a tenant cannot get a second share by having its state rebuilt. A changed share is set in place: a smaller one ends no live session, and refuses new ones until the tenant holds fewer than it.
- **Tests.** `session::tests::registries_in_pools_are_refused_alone_at_their_share`, `a_lower_most_keeps_live_bindings_and_admits_none_above_it`, `places_are_given_back_however_a_binding_ends` (remove, expiry by check and by sweep, drop, panic, poisoned lock), `pools_hold_under_concurrent_binds` (16 threads); `session_shares::tests`; and through the server, `a_tenant_at_its_session_share_leaves_others_their_sessions` (alpha at its share of 3 is refused; beta then opens all 4 of its own; the default tenant opens 5 beside them; alpha's open sessions go on), `a_lowered_session_share_keeps_live_sessions_and_admits_none_above_it` (a tenant added by a reload lowers alpha's share from 4 to 3: its 4 sessions go on, a new one is refused until it holds 2), `a_rebuilt_tenants_old_sessions_give_their_places_back` and `with_tenancy_absent_the_session_limit_is_unchanged`.

### SR-194: no per-tenant caps in the platform config (Info, fixed)

- **What it was.** ADR-0039 section 8 says the platform may lower or raise each cap per tenant. Only `[tenancy]`, for all tenants, and a tenant's own `[limits]`, to lower, existed.
- **Fix.** `[tenancy.overrides.<tenant>]` takes the cap keys of `[tenancy]` and `max_sessions`. The start refuses, with a message that names the tenant and the key: a name that is not a tenant's (`default` and `platform` included), an override for which `[tenancy] directory` has no directory (a misspelt name would otherwise leave the tenant at the `[tenancy]` caps without a word), a 0, a value above the bound of the `[tenancy]` key, and overrides whose shares of one pool add up to more than the tenants' total. A tenant's load starts from its override, and its own `[limits]` may only lower it.
- **Where they can be set.** Only in the platform's file. A `tenant.toml` with `[tenancy]` (its overrides included) or `[proxy]` is refused as platform-only; a tenant's `[limits]` above its override is refused; no `[tenancy]` key, the overrides included, can be set from an `ATTENUO__` variable.
- **Tests.** `config::tenancy::tests::nonsense_overrides_are_refused_naming_the_key` (21 cases), `an_override_raises_or_lowers_one_tenants_caps`, `an_override_for_an_unknown_tenant_is_refused`, `the_session_share_stays_within_the_proxys_sessions`; `registry_tests::a_tenant_cannot_raise_its_own_limits_or_set_its_override`; `config::overrides::tests::tenancy_keys_are_refused_even_when_the_file_has_the_section` (three new variables).

### SR-195: default shares beside shares set by hand (Info, fixed)

- **What it was.** A default share was the tenants' total divided by the number of tenants served, whatever shares other tenants had set by hand. With an override of most of a pool for one tenant, the default shares of the others plus the override added up to more than the total, so a tenant at its default share could be refused below it.
- **Fix.** `TenantCaps::in_force_among`: a default share is the smaller of the even part of the total and an even part of what the shares set by hand leave of it (at least 1). With no share set by hand it is the even part, as before, so nothing changes for a server without overrides. With overrides that pass the checks of SR-201, every tenant can hold its whole share at once. Shares set by hand in `[tenancy]` for every tenant can still add up to more; the server logs it and `tenant_shares_oversubscribed` shows it, now for the session pool too. (As first written this note also named a tenant's `[limits]` as a share set by hand: that was SR-199.)
- **Tests.** `default_shares_fit_in_what_the_shares_set_by_hand_leave`; the server test above checks the default share of the third tenant beside two overrides.

### SR-196: a rebuilt tenant's old sessions hold their places until the old proxy goes (Info, accepted)

When a tenant's state is rebuilt, its old proxy serves no new request, but its session table lives until the last holder of the old state lets go: at once without an open stream, at most `[proxy] stream_recheck_seconds` later with one. Its sessions keep their places in the tenant's share meanwhile, so the new state can open fewer for that time. Only the rebuilt tenant is affected, and never past its own share; dropping the old sessions at the rebuild would need the proxy to reach into another proxy's table. Test: `a_rebuilt_tenants_old_sessions_give_their_places_back`.

### SR-197: overrides are read at start only (Info, accepted)

The platform config is read at start; no reload reads it again. An override changes with a restart. A tenant removed from the directory after the start keeps its override unused, and the next start refuses the override until it is removed, as it refuses any override for a tenant with no directory.

### SR-198: no upper bound on the quota overrides (Info, accepted)

`max_live_leases` and `max_pending_approvals` have no platform bound in `[tenancy]` either (unset means no quota), so an override of them is checked to be at least 1 only. A tenant's own `[limits]` still only lowers them.

### SR-199: a tenant's own `[limits]` value took the other tenants' shares (Medium, fixed)

- **What it was.** `tenant_caps` marked a share as set by hand when the platform set it or when the tenant's own `[limits]` named it. With the `[tenancy]` key unset, the most a tenant may write there is the whole tenants' total. So a tenant that wrote `[limits] max_sessions = 14` with a total of 14 and three tenants served kept a share of 14, and `DefaultSplit::of` left each other tenant 1. The same held for `max_in_flight`, `replay_capacity` and `audit_queue_max`, the three shares built before this branch: there a tenant could already raise its own share to the total by naming it, and the others fell to 1. One tenant's file could so refuse every other tenant far below its fair share, which ADR-0039 section 8 rules out. Tenancy cannot be turned on yet, so no running server was exposed. Medium: a tenant-controlled file broke the isolation of the shared pools, though never the default tenant's reserve.
- **Fix.** Only the platform sets a share by hand: `explicit` is the platform's (`[tenancy]` for every tenant, or the tenant's override). A value in a tenant's `[limits]` is an upper bound on its own share and nothing else: with a default share it gets the smaller of that value and the default share. Lowering a share set by the platform keeps it set by hand, and only frees room.
- **Tests.** `a_tenants_own_limits_at_the_cap_take_nothing_from_the_others` writes each of the four values at the platform's cap into alpha's file, reloads, and checks that every other tenant's shares are as before (also the live in-flight and session shares) and alpha's at most an even part; `a_tenant_cannot_raise_its_own_limits_or_set_its_override` now checks that a tenant's own value is not set by hand (it checked the opposite, which pinned the bug).

### SR-200: a quiet proxy's expired sessions held their places (Low, fixed)

- **What it was.** A registry drops its expired bindings at its own next bind or check. With pools shared by every proxy, the expired sessions of a proxy that gets no request kept their places in its share, the tenants' total and the whole, against every other tenant and the default tenant, with no bound in time.
- **Fix.** Each pool watches the registries in it (held weakly; `SessionPool::watch`), and `SessionPool::sweep` drops their expired bindings. With tenancy on the lease maintenance timer, which tenancy now starts, sweeps the whole (the default tenant's proxy) and every tenant's share at the start of each run (`sweep_session_shares`). So an expired session's places are back at the next run: at most one `[leases] maintenance_interval_seconds` after the previous run ended (a run that took longer delays the next tick), plus the run's wait for the node to be ready. The timer runs only while the node leads, and only a node that leads binds sessions: the MCP routes are leader-only (`cluster::ANY_NODE_ROUTES` lists none of them), so a standby answers them `503 not_leader`. A node that loses the lead keeps its expired sessions' places until it leads again; its timer then runs at once. The `bind` documentation and the config reference say so.
- **Tests.** `session::tests::a_sweep_gives_back_the_places_of_a_quiet_registrys_expired_bindings` (two registries in one pool, the injected clock: the busy one is refused while the quiet one's expired bindings count, and binds again after a sweep); `a_quiet_tenants_expired_sessions_are_swept_within_one_run` (the default tenant refused at the whole while alpha's expired sessions count, served after one sweep; tenancy starts the timer).

### SR-201: default shares could add up to more than a total (Low, fixed)

- **What it was.** A default share is at least 1. So overrides that used the whole total (a=400 and b=300 of 700) left a third tenant a share of 1 and the shares 701, and more tenants served than places did the same with no override. The reference said default shares never oversubscribe; that was not so.
- **Fix.** `config::default_shares_fit`: for each pool where a tenant has a default share, the shares set by hand plus one place per default share must fit in the tenants' total. As first fixed it counted the tenants served, at their loaded caps; that let tenants make a later start fail (SR-205). It now counts every tenant directory at the platform's value. At start a set that does not fit refuses the start with a message naming the key; at a tenants reload a new directory that does not fit is refused and not served (SR-205 has the details). Shares set by hand for every tenant in `[tenancy]` are not checked: they may add up to more, and are reported.
- **Tests.** `default_shares_that_would_not_fit_are_found`; `overrides_that_leave_a_default_share_no_place_refuse_the_start`; `whether_the_shares_fit_depends_on_the_platform_only`.

### SR-202: a share made before the shares were set ignored the tenant's cap (Low, fixed)

- **What it was.** A tenant whose proxy is built between a reload's swap and the setting of the shares got a share of the default size, even when its own cap (an override of 1, say) was lower: a tenant enabled again could open several sessions above its cap until the shares were set, and keep them. Before any default was set the share was an even part of the total for the tenants with a share, which for the first such tenant is the whole total.
- **Fix.** `share_of` takes the tenant's cap (`spec.caps.max_sessions`) and makes the share the smaller of the default and that cap. The default size starts at 1. Before any default is set no tenant proxy is built: the shares are first set by `install_tenancy` (its call to `forget_unserved`), which takes the state by value, before it is put in an `Arc` and before any listener serves; a tenant proxy is built only by `tenancy::proxy::mount`, whose one caller is the build of a tenant's state for a request (`tenancy/routes.rs`); and with tenancy off `mount` refuses. So the old fallback could not be reached; it is replaced by 1, which can never hand out the total.
- **Tests.** `session_shares::tests::a_proxy_built_before_its_share_gets_a_default_one`; `a_proxy_built_before_its_share_is_set_gets_no_more_than_its_cap` (alpha removed and served again with an override of 1, its proxy built before the shares are set: one session, not the default 4); `the_late_session_share_is_the_default_for_one_more_tenant`.

### SR-203: which bound refused a session (Info, fixed)

The warning for a refused session said only that the table was full. It now names the bound (`bound`: `tenant_share`, `tenants_total`, `whole`, or `registry_max` for the proxy's own `max_sessions`), from `SessionRegistry::bind_at`. Each tenant's share is gauged, as its audit writer share is: `tenant_session_share_held` and `tenant_session_share_most`, labelled by `tenant` (the gauges hold the share weakly, so they never keep a share alive). Also: `give_one_back` asserts in debug builds that a place was held, and a test fixes the order places are taken in (from the leaf to the root, so a refusal at a share never counts in the whole, even for a moment). `TenantCaps` feeds no stored or cluster digest: the digests in force are of the files' bytes, and `explicit` is not serialized, so nothing changes for an existing cluster. Tests: `a_refusal_names_the_bound_it_hit`, `places_are_taken_from_the_leaf_to_the_root`, `tenants_at_their_total_leave_the_default_tenant_its_reserve`.

### SR-204: the default tenant can bind the whole (Info, accepted)

The default tenant's proxy counts in the whole of `[proxy] max_sessions` and has no share: it can bind all of it, also the places the tenants' shares would use. So the tenants are kept from each other, and the default tenant from the tenants (the reserve of one eighth), but the tenants are not kept from the default tenant. This is the same as the in-flight cap, and the default tenant is the platform's own; the threat model says so. Test: `tenants_at_their_total_leave_the_default_tenant_its_reserve` (with every share set to 10 of a total of 14, alpha holds 10, beta is refused at the tenants' total while below its share, and the default tenant gets the reserve of 2, then is refused at the whole).

### SR-205: tenants could make the next start fail (Medium, fixed)

- **What it was.** As first fixed (SR-201), the check that default shares fit counted the tenants served, at their caps as loaded, and a failed check at start refused the whole server. Both depend on a tenant's own file: its `enabled` and its `[limits]`. With a total of 700 and overrides a=400 and b=300, a tenant c with a default share and `enabled = false` passed the start; c then enabled itself, the reload rightly refused it, and the next restart counted 701 and refused to start for every tenant and the default tenant. Or, with a=400 and b=299, a lowered its own share to 1, a new tenant z then fitted and was served, and when a removed its line the reload refused its growth, but the restart counted 400 + 299 + 2 and failed. The reload also took growing tenants in name order, so which of two tenants growing back in one reload was refused depended on their names. Tenancy cannot be turned on yet, so no running server was exposed. Medium: tenants' own files could deny service to the whole server at its next start.
- **Fix.** The fit check no longer reads anything a tenant writes. Every tenant directory counts, enabled or not, loaded or refused, at the platform's value: its override, or one place for a default share (`Tenancy::platform_caps_of`, `Tenancy::dirs_fit`). It runs at start over every directory, and at each tenants reload for each new directory only (`refuse_unfit_dirs`, in name order): one that does not fit is refused, listed in the reload's `refused` with the key, and not served, and nothing else changes. Such a directory is checked again at each reload while it is there (its reason carries `DOES_NOT_FIT`), and fits once another directory is removed. A directory removed from the disk, a retired name among them, stops counting at the next reload or start. A tenant lowering its own value frees no room for another, so its raising it back can refuse nothing, and nothing depends on the order of names. Of the reload's old logic only the check of new directories remains; the kept, grown and new groups are gone. So only the platform (adding a directory, changing an override or a total) can make a start fail this check, and the start names the key.
- **Totals.** The check uses `TenantTotals::of` the platform config; the pools in force are built from the same config with the same arithmetic: the in-flight total from `[limits] max_in_flight`, or the largest count `[limits]` takes when it is 0, in both `Limits::new` and `Bounds::of`; the replay total from `DEFAULT_REPLAY_CAPACITY` in both; the writer's from `[audit] append_queue_max` (checked into range by `append_limits`); the sessions' from `[proxy] max_sessions`. `the_fit_check_uses_the_totals_in_force` checks that they are equal with the in-flight cap off and set, and with other queue and session sizes.
- **Tests.** `whether_the_shares_fit_depends_on_the_platform_only` (`off` enables itself and alpha lowers its share and raises it back with no refusal; a new directory that fits is served; a restart serves the same tenants; a new directory that does not fit is refused alone at each reload and not served; while it is there a restart is refused naming the key; once another directory is removed it fits); `overrides_that_leave_a_default_share_no_place_refuse_the_start` (a disabled directory counts, and so does one whose files are refused); `the_fit_check_uses_the_totals_in_force`.

### SR-206: the refusal's text had runs of spaces (Info, fixed)

Two line continuations of the `Unfit` message were lost, so the text had runs of spaces in the middle. The message is now one line, and two tests compare it whole: `default_shares_that_would_not_fit_are_found` and `overrides_that_leave_a_default_share_no_place_refuse_the_start`.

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
| A tenant's own `[limits] max_in_flight` counts as set by hand (SR-199) | `a_tenants_own_limits_at_the_cap_take_nothing_from_the_others` |
| A tenant's own `[limits] replay_capacity` counts as set by hand | `a_tenants_own_limits_at_the_cap_take_nothing_from_the_others` |
| A tenant's own `[limits] audit_queue_max` counts as set by hand | `a_tenants_own_limits_at_the_cap_take_nothing_from_the_others` |
| A tenant's own `[limits] max_sessions` counts as set by hand | `a_tenants_own_limits_at_the_cap_take_nothing_from_the_others`, `a_tenant_cannot_raise_its_own_limits_or_set_its_override` |
| The maintenance run does not sweep the sessions (SR-200) | `a_quiet_tenants_expired_sessions_are_swept_within_one_run` |
| A pool's sweep sweeps no registry | `session::tests::a_sweep_gives_back_the_places_of_a_quiet_registrys_expired_bindings` |
| A proxy's registry not watched by its pool | `a_quiet_tenants_expired_sessions_are_swept_within_one_run` |
| Tenancy does not start the maintenance timer | `a_quiet_tenants_expired_sessions_are_swept_within_one_run` |
| The sweep skips the tenants' shares | `a_quiet_tenants_expired_sessions_are_swept_within_one_run` |
| No fit check at start (SR-201, SR-205) | `overrides_that_leave_a_default_share_no_place_refuse_the_start`, `whether_the_shares_fit_depends_on_the_platform_only` |
| The fit check allows one place too many | `default_shares_that_would_not_fit_are_found`, `overrides_that_leave_a_default_share_no_place_refuse_the_start`, `whether_the_shares_fit_depends_on_the_platform_only` |
| The start counts only enabled tenant directories (SR-205) | `overrides_that_leave_a_default_share_no_place_refuse_the_start` |
| The start counts only tenant directories whose files load (SR-205) | `overrides_that_leave_a_default_share_no_place_refuse_the_start` |
| The fit check ignores the overrides (SR-205) | `overrides_that_leave_a_default_share_no_place_refuse_the_start`, `whether_the_shares_fit_depends_on_the_platform_only` |
| No fit check of a new tenant directory at reload (SR-205) | `whether_the_shares_fit_depends_on_the_platform_only` |
| A directory refused for not fitting is not checked again at reload | `whether_the_shares_fit_depends_on_the_platform_only` |
| A removed tenant directory still counts at reload | `whether_the_shares_fit_depends_on_the_platform_only` |
| The refusal text changed (SR-206) | `default_shares_that_would_not_fit_are_found`, `overrides_that_leave_a_default_share_no_place_refuse_the_start` |
| The fit check takes its totals from another source than the totals in force | `the_fit_check_uses_the_totals_in_force`, `overrides_that_leave_a_default_share_no_place_refuse_the_start`, `whether_the_shares_fit_depends_on_the_platform_only` |
| A share made before the shares are set ignores the tenant's cap (SR-202) | `a_proxy_built_before_its_share_is_set_gets_no_more_than_its_cap`, `session_shares::tests::a_proxy_built_before_its_share_gets_a_default_one` |
| The share made before any default is set is large | `session_shares::tests::a_proxy_built_before_its_share_gets_a_default_one` |
| `set_default_share` not called for sessions in `serve_tenant_shares` | `the_late_session_share_is_the_default_for_one_more_tenant`, `a_proxy_built_before_its_share_is_set_gets_no_more_than_its_cap` |
| The late session share worked out from `split`, not `split.with_one_more()` | `the_late_session_share_is_the_default_for_one_more_tenant` |
| `.max(1)` dropped in `set_default_share` | `session_shares::tests::a_proxy_built_before_its_share_gets_a_default_one` |
| A tenant's share not inside the tenants' total | `tenants_at_their_total_leave_the_default_tenant_its_reserve` |
| The session pool left out of `tenant_shares_oversubscribed` | `tenants_at_their_total_leave_the_default_tenant_its_reserve` |
| The refusal's log line names no bound (SR-203) | `tenants_at_their_total_leave_the_default_tenant_its_reserve` |
| The most gauge reads the places held | `tenants_at_their_total_leave_the_default_tenant_its_reserve` |
| Places taken from the root to the leaf | `session::tests::places_are_taken_from_the_leaf_to_the_root` |

Three of these first survived, and the tests were made stronger. The start counting only tenant directories whose files load passed because no test had such a directory; the start test now adds one and checks that the start is refused with it and served without it. A tenant's own `[limits] max_in_flight` or `replay_capacity` at the cap was then also refused by the reload's fit check as first written (SR-201), so the tenant kept its old shares and the test, which did not check that the reload loaded it, passed; it now checks that the reload changed the tenant and refused nothing. Tenancy not starting the maintenance timer was hidden because the default retentions start it anyway; the test now turns them off and checks that nothing but tenancy wants the timer. The asserts of `pools_hold_under_concurrent_binds` that could not fail by construction (a count read under the lock it is taken under) are gone; it checks that the pools count exactly the bindings held, and nothing once the registries are dropped.

## Not changed

- No schema change, no new HTTP error code, no new route. The refusal of a session past a share is the existing `503 session_registry_full`. The two gauges of SR-203 are the only new series, written only with tenancy on.
- With `[tenancy]` absent the default tenant's proxy has no pool and every record, route, metric and limit is as before (`with_tenancy_absent_the_session_limit_is_unchanged`, and the existing tenancy-off tests).
- `max_sessions_per_principal` applies inside each tenant's proxy, as before.
