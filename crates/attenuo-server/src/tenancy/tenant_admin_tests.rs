//! Every admin route of a tenant (`/t/{tenant}/admin/...`), each with real objects behind it: a
//! lease, a decision that charged a run limit, a pending approval, records, a checkpoint and a
//! wrapped encryption key, the same in `alpha` and in `beta`. Only `beta` has an export sink, and
//! `alpha` has one record more. For each route of [`TENANT_ROUTES`]:
//!
//! - `alpha`'s admin on `beta`'s path gets the answer of a tenant that does not exist, and no
//!   row of the store changes;
//! - `alpha`'s admin on its own path, naming `beta`'s objects, gets nothing of `beta`'s, and
//!   no row of `beta`'s changes;
//! - `beta`'s admin on `beta`'s path gets `beta`'s own answer, and no row of `alpha`'s changes.

use attenuo_audit::{AuditExportCursors as _, AuditLog as _, AuditSink as _, LeaseRegistry as _};

use super::*;
use crate::tenancy::admin_scope_tests::{key_row, TENANT_ROUTES};

/// What one tenant has for its admin routes to answer with.
struct Objects {
    /// A root token with a run limit on `read_file`, and its lease.
    token: String,
    lease: LeaseId,
    /// A second run's lease, for the revocation by a selector.
    other_lease: LeaseId,
    /// The id of an allowed call that charged the run limit.
    decision: String,
    /// The id of an approval that waits for a decision.
    approval: String,
    /// The id of the first record of the tenant's chain.
    first: String,
    /// The id of the tenant's encryption key.
    key: String,
}

/// Make [`Objects`] in `name`, each through the tenant's own routes.
async fn objects(app: &axum::Router, state: &Arc<AppState>, name: &str) -> Objects {
    let t = tenant(state, name).await;
    let limited = Capability::new("github", "read_file").with_limits(attenuo_core::Limits {
        calls: Some(2),
        ..Default::default()
    });
    let (token, lease) = mint_root_with(
        state,
        &t,
        None,
        "https://idp.example",
        CapabilitySet::from_iter([limited, Capability::new("github", "delete_repo")]),
    );
    let (_, other_lease) = mint_root(state, &t);
    let called = send(
        app,
        "POST",
        &format!("/t/{name}/access/v1/evaluation"),
        &[("authorization", &bearer(&token))],
        Some(authzen_body("read_file")),
    )
    .await;
    let called = called.json();
    assert_eq!(called["decision"], true, "{name}: {called}");
    let decision = called["context"]["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{name}: no decision id: {called}"))
        .to_owned();
    let approval = ask(app, name, &token).await;
    let key = format!("key-of-{name}");
    let id = attenuo_core::TenantId::parse(name).unwrap();
    let kept = state.unscoped_leases().insert_key_row(&id, &key_row(&key));
    assert!(kept.unwrap(), "{name}: the key row");
    Objects {
        token,
        lease,
        other_lease,
        decision,
        approval,
        first: t
            .stores
            .audit
            .entry_at(1)
            .unwrap()
            .unwrap()
            .record
            .id
            .to_string(),
        key,
    }
}

/// `route` under `path_of`'s prefix, asking for the objects `of`, and its body.
fn request(path_of: &str, method: &str, route: &str, of: &Objects) -> (String, Option<Value>) {
    // The second approval route shares its parameter's name with the record's.
    let id = if route.starts_with("/admin/approvals/") {
        &of.approval
    } else {
        &of.decision
    };
    let path = route
        .replace("{lease_id}", &of.lease.0.to_string())
        .replace("{seq}", "1")
        .replace("{id}", id);
    let body = (method == "POST").then(|| match route {
        "/admin/budgets/refund" => json!({"decision_id": of.decision, "reason": "test"}),
        "/admin/policies/evaluate" => {
            let mut body = authzen_body("read_file");
            body["token"] = json!(of.token);
            body
        }
        "/admin/leases/revoke" => json!({"chain_id": of.other_lease.0, "reason": "test"}),
        "/admin/connections/delete" => json!({"issuer": "https://idp.example", "user_key": "u"}),
        "/admin/approvals/{id}" => json!({"decision": "grant"}),
        _ => json!({}),
    });
    (format!("/t/{path_of}{path}"), body)
}

/// Every row of the store's file, by table, as text; with `tenant`, only that tenant's rows, of
/// the tables that name one.
fn rows(file: &str, tenant: Option<&str>) -> BTreeMap<String, Vec<String>> {
    let db = rusqlite::Connection::open(file).unwrap();
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = BTreeMap::new();
    for table in tables {
        let mut all = db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let columns: Vec<String> = all.column_names().map(str::to_owned).collect();
        let named = columns.iter().position(|c| c == "tenant" || c == "chain");
        if tenant.is_some() && named.is_none() {
            continue;
        }
        let mut kept = Vec::new();
        let mut read = all.query([]).unwrap();
        while let Some(row) = read.next().unwrap() {
            let values: Vec<rusqlite::types::Value> =
                (0..columns.len()).map(|i| row.get(i).unwrap()).collect();
            // The liveness marker, which the server moves every few seconds.
            if values[0] == rusqlite::types::Value::Text("dpop_max_iat".into()) {
                continue;
            }
            let of = named.map(|i| &values[i]);
            if tenant.is_none_or(|t| of == Some(&rusqlite::types::Value::Text(t.to_owned()))) {
                kept.push(format!("{values:?}"));
            }
        }
        kept.sort();
        out.insert(table, kept);
    }
    out
}

/// Whether the checkpoint `t`'s chain owes by now is stored: one at each multiple of the
/// fixture's `checkpoint_every`, signed on a thread of its own.
fn signed(t: &TenantState) -> bool {
    let audit = &t.stores.audit;
    let head = audit.head().unwrap().expect("records").seq;
    let newest = audit.checkpoints_before(head + 1, 1).unwrap();
    newest.first().is_some_and(|c| c.seq >= head - head % 4)
}

/// What `route`, asked by `beta`'s own admin for `beta`'s objects, must answer: whether the
/// text `body` is it. `beta`'s chain, and no other, has `entries` records.
fn is_betas_answer(method: &str, route: &str, body: &str, beta: &Objects, entries: u64) -> bool {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let lease = beta.lease.0.to_string();
    match (method, route) {
        ("GET", "/admin/whoami") => v["name"] == "beta-op" && v["scope"]["tenant"] == "beta",
        // Only `beta` has a sink, so its export is `ok` and not `off`.
        ("GET", "/admin/readyz") => v["status"] == "ready" && v["checks"]["export"] == "ok",
        ("GET", "/admin/leases/{lease_id}") => {
            v["lease_id"] == lease.as_str() && v["active"] == true
        }
        ("GET", "/admin/leases/{lease_id}/tree") => body.contains(&lease),
        ("GET", "/admin/audit" | "/admin/audit/export") => body.contains(&beta.decision),
        ("GET", "/admin/audit/verify") => v["ok"] == true && v["entries"] == entries,
        ("GET", "/admin/audit/entries/{seq}") => v["entry"]["record"]["id"] == beta.first.as_str(),
        ("GET", "/admin/audit/records/{id}") => {
            v["entry"]["record"]["id"] == beta.decision.as_str()
        }
        ("GET", "/admin/audit/checkpoints") => v["checkpoints"]
            .as_array()
            .is_some_and(|c| !c.is_empty() && c.iter().all(|c| c["tenant"] == "beta")),
        ("GET", "/admin/audit/checkpoint") => v["seq"] == entries && v["tenant"] == "beta",
        ("GET", "/admin/audit/export/sinks") => v["sinks"][0]["name"] == "siem",
        ("GET", "/admin/encryption/keys") => {
            v["tenant"] == "beta"
                && v["keys"]
                    .as_array()
                    .is_some_and(|k| k.len() == 1 && k[0]["key_id"] == beta.key.as_str())
        }
        ("GET", "/admin/policies") => body.contains("attenuo_tenant == \\\"beta\\\""),
        ("GET", "/admin/approvals" | "/admin/approvals/{id}") => body.contains(&beta.approval),
        ("POST", "/admin/policies/evaluate") => {
            v["decision"] == "allow"
                && v["chain_source"] == "token"
                && v["budget"]["calls_remaining"] == 1
        }
        ("POST", "/admin/budgets/refund") => {
            v["decision_id"] == beta.decision.as_str() && v["refunded"] == 1
        }
        ("POST", "/admin/approvals/{id}") => v["state"] == "granted",
        ("POST", "/admin/leases/revoke") => v["revoked_count"] == 1,
        // `beta` has no connect pages. `connect_deletion_tests` has tenants with them.
        ("POST", "/admin/connections/delete") => v["code"] == "not_found",
        ("POST", "/admin/leases/{lease_id}/revoke") => v["revoked"] == 1,
        ("POST", "/admin/policies/reload" | "/admin/keys/reload") => v["tenant"] == "beta",
        _ => false,
    }
}

/// See the module's text. The routes that end something of a tenant's go last, so that each
/// route before them has its object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_admin_route_answers_its_own_tenant_and_nothing_of_it_to_another() {
    let sink = Hook::new().await;
    let mut f = fixture();
    let file = f._tmp.path().join("attenuo.sqlite").display().to_string();
    f.config.audit.sqlite_path = file.clone();
    tenant_operator(&f, "alpha");
    tenant_operator(&f, "beta");
    tenant_export(&f, "beta", &sink.url);
    let (app, state) = f.server();
    let alpha = objects(&app, &state, "alpha").await;
    let beta = objects(&app, &state, "beta").await;
    let (alpha_state, beta_state) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    // One record more in `alpha`, so that no two chains have the same length.
    mint_root(&state, &alpha_state);
    // The checkpoints that are due are signed, every record of `beta` is at its sink and the
    // cursor is stored: nothing writes on its own.
    until("the checkpoints", || {
        signed(&alpha_state) && signed(&beta_state)
    })
    .await;
    let head = beta_state
        .stores
        .audit
        .head()
        .unwrap()
        .expect("records")
        .seq;
    until("beta's export", || {
        sink.record_ids().len() as u64 == head
            && beta_state
                .stores
                .audit
                .export_cursors()
                .unwrap()
                .iter()
                .any(|c| c.delivered_seq == head)
    })
    .await;

    let mut routes = TENANT_ROUTES.to_vec();
    routes.sort_by_key(|(method, route)| match (*method, *route) {
        ("GET", _) => 0,
        (_, "/admin/policies/evaluate") => 1,
        (_, "/admin/budgets/refund" | "/admin/approvals/{id}") => 2,
        (_, "/admin/leases/revoke") => 3,
        (_, "/admin/leases/{lease_id}/revoke") => 4,
        _ => 5,
    });
    let alphas = bearer(&operator_token("alpha"));
    let betas = bearer(&operator_token("beta"));

    // How many records the chain of `of` has.
    let entries = |of: &str| {
        let table = if of == "default" {
            "audit"
        } else {
            "tenant_audit"
        };
        let all = &rows(&file, (of != "default").then_some(of));
        all.get(table).map_or(0, |rows| rows.len() as u64)
    };

    // `alpha`'s admin on `beta`'s path, naming `beta`'s objects.
    let before = rows(&file, None);
    assert!(before["leases"].len() >= 4, "{before:?}");
    for (method, route) in &routes {
        let (path, body) = request("beta", method, route, &beta);
        let auth = [("authorization", alphas.as_str())];
        let there = send(&app, method, &path, &auth, body.clone()).await;
        let (path, _) = request("nobody", method, route, &beta);
        let unknown = send(&app, method, &path, &auth, body).await;
        assert_eq!(there.status, StatusCode::NOT_FOUND, "{method} {route}");
        assert_eq!(there.code(), "tenant_unknown", "{method} {route}");
        assert_eq!(there.bytes, unknown.bytes, "{method} {route}");
        assert_eq!(rows(&file, None), before, "{method} {route}");
    }

    // `alpha`'s admin on its own path, naming `beta`'s objects: they are not there.
    let before = rows(&file, Some("beta"));
    assert!(before["leases"].len() >= 2, "{before:?}");
    let of_beta = [
        beta.lease.0.to_string(),
        beta.other_lease.0.to_string(),
        beta.approval.clone(),
        "beta".to_owned(),
        "siem".to_owned(),
        beta.first.clone(),
        beta.key.clone(),
    ];
    for (method, route) in &routes {
        let own = entries("alpha");
        let (path, body) = request("alpha", method, route, &beta);
        // What was asked for may be given back in a refusal.
        let asked = format!("{path} {}", body.clone().unwrap_or_default());
        let a = send(&app, method, &path, &[("authorization", &alphas)], body).await;
        let text = String::from_utf8_lossy(&a.bytes).into_owned();
        for part in &of_beta {
            assert!(
                asked.contains(part) || !text.contains(part),
                "{method} {route}: {text}"
            );
        }
        match *route {
            "/admin/leases/revoke" => assert_eq!(a.json()["matched_count"], 0, "{text}"),
            "/admin/policies/evaluate" => assert_eq!(a.code(), "invalid_token", "{text}"),
            "/admin/audit/verify" => assert_eq!(a.json()["entries"], own, "{text}"),
            // Only `beta` has a sink.
            "/admin/readyz" => assert_eq!(a.json()["checks"]["export"], "off", "{text}"),
            r if r.contains("{lease_id}") || r.contains("{id}") || r.contains("refund") => {
                assert_eq!(a.status, StatusCode::NOT_FOUND, "{method} {route}: {text}");
            }
            // No tenant here has connect pages.
            "/admin/connections/delete" => {
                assert_eq!(a.status, StatusCode::NOT_FOUND, "{method} {route}: {text}");
            }
            _ => assert_eq!(a.status, StatusCode::OK, "{method} {route}: {text}"),
        }
        assert_eq!(rows(&file, Some("beta")), before, "{method} {route}");
    }

    // `beta`'s admin on `beta`'s path.
    let of_alpha = [
        alpha.lease.0.to_string(),
        alpha.other_lease.0.to_string(),
        alpha.decision.clone(),
        alpha.approval.clone(),
        alpha.key.clone(),
    ];
    until("alpha's checkpoint", || signed(&alpha_state)).await;
    let before = rows(&file, Some("alpha"));
    let mut wrong = Vec::new();
    for (method, route) in &routes {
        let own = entries("beta");
        if *route == "/admin/audit/verify" {
            for other in ["alpha", "platform", "default"] {
                assert_ne!(entries(other), own, "{other}: a chain of another length");
            }
        }
        let (path, body) = request("beta", method, route, &beta);
        let a = send(&app, method, &path, &[("authorization", &betas)], body).await;
        let text = String::from_utf8_lossy(&a.bytes).into_owned();
        let status = match *route {
            "/admin/connections/delete" => StatusCode::NOT_FOUND,
            _ => StatusCode::OK,
        };
        let right = a.status == status
            && is_betas_answer(method, route, &text, &beta, own)
            && !of_alpha.iter().any(|part| text.contains(part));
        if !right {
            wrong.push(format!("{method} {route}: {} {text}", a.status));
        }
        assert_eq!(rows(&file, Some("alpha")), before, "{method} {route}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // What `beta`'s admin ended is ended in `beta`, and `alpha`'s is as it was.
    let now = state.now();
    for (t, of, active) in [(&alpha_state, &alpha, true), (&beta_state, &beta, false)] {
        for lease in [&of.lease, &of.other_lease] {
            assert_eq!(t.stores.leases.is_active(lease, now).unwrap(), active);
        }
    }
}
