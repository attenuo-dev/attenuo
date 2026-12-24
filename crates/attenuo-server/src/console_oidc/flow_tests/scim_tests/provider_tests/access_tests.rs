//! Who may call, what a call can never give, and what a person can still do after one.

use super::*;

/// The routes of the listener, each with a method that it takes.
const ROUTES: &[(&str, &str)] = &[
    ("GET", USERS),
    ("POST", USERS),
    ("GET", "/scim/v2/Users/x"),
    ("PUT", "/scim/v2/Users/x"),
    ("PATCH", "/scim/v2/Users/x"),
    ("DELETE", "/scim/v2/Users/x"),
    ("GET", "/scim/v2/ServiceProviderConfig"),
    ("GET", "/scim/v2/ResourceTypes"),
    ("GET", "/scim/v2/ResourceTypes/User"),
    ("GET", "/scim/v2/Schemas"),
    ("GET", "/scim/v2/Schemas/x"),
    ("GET", "/scim/v2/Me"),
    ("POST", "/scim/v2/Bulk"),
    ("GET", GROUPS),
    ("POST", GROUPS),
    ("GET", "/scim/v2/Groups/x"),
    ("PUT", "/scim/v2/Groups/x"),
    ("PATCH", "/scim/v2/Groups/x"),
    ("DELETE", "/scim/v2/Groups/x"),
    ("GET", "/nothing"),
];

/// Point 2 of ADR section 9: the provider's token is refused on every other listener, and no
/// other credential works on this one. A refused call changes nothing and writes no record.
#[tokio::test]
async fn each_credential_works_on_its_own_listener_only() {
    let h = start(UnknownAccountsRule::Refuse).await;
    // The bound on wrong tokens has a test of its own.
    let h = restart(h, |c| c.limits.admin_failed_auth_per_minute = 0).await;
    let p = Provider::of(&h).await;
    let id = p.made(ALICE).await;
    let session = h.sign_in().await;
    let records = log_length(&h).await;

    for on in [&h.admin, &h.console, &h.main] {
        for path in [
            "/admin/whoami",
            "/admin/audit",
            "/admin/console/accounts",
            "/admin/console/groups",
            "/admin/policies",
        ] {
            let r = client()
                .get(on.url(path))
                .bearer_auth(TOKEN)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
        // Nor is a SCIM path there, for the right token of either side.
        for token in [TOKEN, ADMIN] {
            let r = client()
                .get(on.url("/scim/v2/ServiceProviderConfig"))
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
        }
    }

    let cookie = format!("{}={session}", super::super::super::super::SESSION_COOKIE);
    let admin = format!("Bearer {ADMIN}");
    let as_session = format!("Bearer {session}");
    let basic = format!("Basic {}", STANDARD.encode(format!("{TOKEN}:")));
    let dpop = format!("DPoP {TOKEN}");
    let strangers: &[&[(&str, &str)]] = &[
        &[],
        &[("authorization", &admin)],
        &[("authorization", &as_session)],
        &[("cookie", &cookie)],
        &[("authorization", "Bearer scim-two")],
        &[("authorization", &basic)],
        &[("authorization", &dpop)],
        &[("authorization", TOKEN)],
        &[
            ("authorization", "Bearer scim-one"),
            ("authorization", "Bearer scim-one"),
        ],
    ];
    let at = format!("{USERS}/{id}");
    for headers in strangers {
        for (method, path) in ROUTES.iter().copied().chain([("DELETE", at.as_str())]) {
            let mut headers = headers.to_vec();
            headers.push(("content-type", "application/json"));
            let a = p.send(method, path, &headers, b"{}".to_vec()).await;
            assert_eq!(a.status, 401, "{method} {path} with {headers:?}");
            assert_eq!(a.headers["www-authenticate"], "Bearer");
            assert_eq!(a.body.get("scimType"), None);
            let text = a.body.to_string();
            assert!(!text.contains("scim-") && !text.contains("sha"), "{text}");
        }
    }
    assert_eq!(p.get(&at).await.status, 200);
    assert_eq!(log_length(&h).await, records);
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
}

/// No admin route, no metrics and no health on the listener, for the right token.
#[tokio::test]
async fn the_listener_serves_nothing_but_scim() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    for (_, path, _, _) in crate::operators::ROUTE_ROLES {
        for method in ["GET", "POST"] {
            assert_eq!(
                p.text(method, path, "").await.status,
                404,
                "{method} {path}"
            );
        }
    }
    for path in [
        "/",
        "/healthz",
        "/readyz",
        "/leaderz",
        "/metrics",
        "/token",
        "/mcp/github",
        "/admin/ui/",
        "/scim/v2",
        "/scim/v1/Users",
        "/scim/v2/groups",
        "/scim/v2/users",
    ] {
        assert_eq!(p.get(path).await.status, 404, "{path}");
    }
    assert_eq!(
        p.text("POST", "/scim/v2/Users/.search", "{}").await.status,
        405
    );
    let a = p.text("DELETE", USERS, "").await;
    assert_eq!(
        (a.status, &a.headers["allow"]),
        (405, &"GET,HEAD,POST".parse().unwrap())
    );
}

/// Point 1: roles, groups, entitlements and a password in a call give no role and are not kept.
/// The role at the next sign-in is the one of the ID token's claims.
#[tokio::test]
async fn a_call_gives_no_role_and_keeps_nothing_else() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    // The person's claims give the least role.
    h.idp.claims(|c| {
        c.insert(CLAIM.into(), json!(ALICE));
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let secret = format!("pw-{}", hex::encode(super::super::super::super::random32()));
    let extra = json!({
        "roles": [{"value": ADMINS, "primary": true}, {"value": "admin"}],
        "groups": [{"value": ADMINS, "display": ADMINS}],
        "entitlements": [{"value": "platform-admin-entitlement"}],
        "password": secret,
        "scope": "platform",
        "emails": [{"value": "private-address@example.com", "type": "work"}],
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "dep-7"},
    });
    let mut body = user(ALICE, "alice@example.com");
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let made = p.post(&body).await;
    let id = made.id();
    let put = p.put(&id, &body).await;
    let mut ops: Vec<Value> = extra
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(k, v)| ["add", "replace"].map(|op| json!({"op": op, "path": k, "value": v})))
        .collect();
    ops.push(json!({"op": "replace", "value": extra}));
    let patched = p.patch(&id, json!(ops)).await;
    let shown = p.get(&format!("{USERS}/{id}")).await;
    for a in [&made, &put, &patched, &shown] {
        assert!(a.status < 300, "{a:?}");
        let members: Vec<&String> = a.body.as_object().unwrap().keys().collect();
        assert_eq!(members.len(), 6, "{members:?}");
    }
    let session = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert_eq!(who["role"], "viewer", "{who}");
    // Nothing of it is anywhere in the database.
    let mut kept = Vec::new();
    for entry in std::fs::read_dir(h.dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.to_string_lossy().contains("audit.sqlite") {
            kept.extend(std::fs::read(path).unwrap());
        }
    }
    let holds = |text: &str| kept.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(holds("alice@example.com"), "the search finds what is kept");
    for text in [
        secret.as_str(),
        "platform-admin-entitlement",
        "private-address",
        "dep-7",
    ] {
        assert!(!holds(text), "{text} was kept");
    }
}

/// Point 6: no call changes a credential of an admin, the console's roles or the provider's
/// tokens.
#[tokio::test]
async fn the_admins_credentials_are_the_same_after_every_call() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let in_force = || serde_json::to_value(crate::cluster_status::in_memory(&h.state)).unwrap();
    let before = in_force();
    assert!(before.to_string().contains("console_roles"), "{before}");
    let id = p.made(ALICE).await;
    let whole = user(ALICE, "another-name");
    let calls = [
        p.get(USERS).await,
        p.put(&id, &whole).await,
        p.set(&id, false).await,
        p.set(&id, true).await,
        p.put(&id, &with(whole.clone(), "active", json!("no")))
            .await,
        p.post(&whole).await,
        p.delete(&id).await,
        p.get("/scim/v2/Schemas").await,
    ];
    let answers: Vec<u16> = calls.iter().map(|a| a.status).collect();
    assert_eq!(answers, [200, 200, 200, 200, 400, 409, 204, 200]);
    assert_eq!(in_force(), before);
    let who = admin_get(&h, "/admin/whoami").await;
    assert_eq!(who["role"], "admin", "{who}");
}

/// Point 4: a sign-in that waits at the provider while the person is switched off makes no
/// session, and one that is there ends with the call.
#[tokio::test]
async fn a_person_who_is_switched_off_is_signed_out() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let id = p.made(ALICE).await;
    signed_out(&h, &p, &id).await;
}

pub(in crate::console_oidc::flow_tests::scim_tests) async fn signed_out(
    h: &H,
    p: &Provider,
    id: &str,
) {
    let whole = user(ALICE, &name_of(ALICE));
    let ended = "attenuo_scim_sessions_ended_total";
    // Each call that says `false`, with the state it leaves.
    for (call, state) in [
        ("patch", is("inactive", false)),
        ("put", is("inactive", false)),
        ("refused patch", is("active", true)),
        ("refused create", is("active", true)),
        ("delete", is("deleted", false)),
    ] {
        let session = h.sign_in().await;
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
        let before = sample(h, ended);
        let answer = held_callback(h, async {
            let off = with(whole.clone(), "active", json!(false));
            let (a, status) = match call {
                "patch" => (p.set(id, false).await, 200),
                "put" => (p.put(id, &off).await, 200),
                "refused patch" => {
                    let ops = json!([
                        {"op": "replace", "path": "active", "value": false},
                        {"op": "remove", "path": "userName"},
                    ]);
                    (p.patch(id, ops).await, 400)
                }
                "refused create" => (p.post(&off).await, 409),
                _ => (p.delete(id).await, 204),
            };
            assert_eq!(a.status, status, "{call}: {a:?}");
        })
        .await;
        assert_eq!(answer, INACTIVE.1, "{call}");
        assert_eq!(state_of(h, ALICE).await, state, "{call}");
        assert_eq!(
            h.whoami(&session).await.0,
            StatusCode::UNAUTHORIZED,
            "{call}"
        );
        assert_eq!(as_str(&h.sign_in_refused().await), INACTIVE, "{call}");
        assert!((sample(h, ended) - before - 1.0).abs() < 0.5, "{call}");
        if call != "delete" {
            assert_eq!(p.set(id, true).await.status, 200, "{call}");
        }
    }
}

/// `false` and then `true` in one `PATCH`: the account stays active, its session ends, and a
/// sign-in that began before makes none.
#[tokio::test]
async fn off_and_on_in_one_call_signs_the_person_out() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let id = p.made(ALICE).await;
    off_and_on(&h, &p, &id).await;
}

pub(in crate::console_oidc::flow_tests::scim_tests) async fn off_and_on(
    h: &H,
    p: &Provider,
    id: &str,
) {
    let session = h.sign_in().await;
    let answer = held_callback(h, async {
        let ops = json!([
            {"op": "replace", "path": "active", "value": false},
            {"op": "replace", "path": "active", "value": true},
        ]);
        let a = p.patch(id, ops).await;
        assert_eq!((a.status, &a.body["active"]), (200, &json!(true)));
    })
    .await;
    assert_eq!(answer, AGAIN.1);
    assert_eq!(state_of(h, ALICE).await, is("active", false));
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    let again = h.sign_in().await;
    assert_eq!(h.whoami(&again).await.0, StatusCode::OK);
    assert_eq!(p.set(id, false).await.status, 200);
    assert_eq!(p.set(id, true).await.status, 200);
}

/// The code of the refusal of a sign-in whose callback waits at the provider's token endpoint
/// while `meanwhile` runs.
pub(super) async fn held_callback(
    h: &H,
    meanwhile: impl std::future::Future<Output = ()>,
) -> String {
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let callback = h.refused(&query, Some(&s.login_cookie));
    let release = async {
        hold.entered.notified().await;
        h.idp.knobs(|k| k.hold_token = None);
        meanwhile.await;
        hold.release.notify_one();
    };
    tokio::join!(callback, release).0 .1
}

/// `GET /admin/console/accounts`: an admin of the platform reads it on the admin API and on the
/// console, page by page. Without the section it is not there.
#[tokio::test]
async fn an_admin_reads_the_accounts_and_nobody_else_does() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let path = "/admin/console/accounts";
    let mut ids = Vec::new();
    for person in [ALICE, "b", "c", "d", "e"] {
        h.clock.advance(Duration::from_secs(1));
        ids.push(p.made(person).await);
    }
    p.set(&ids[1], false).await;
    p.post(&with(user("c", "c"), "active", json!(false))).await;
    p.delete(&ids[3]).await;

    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let (status, on_console) = {
        let r = h
            .session_req(reqwest::Method::GET, path, &session)
            .header(super::super::super::super::CSRF_HEADER, csrf)
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    assert_eq!(status, StatusCode::OK, "{on_console}");
    let whole = admin_get(&h, path).await;
    assert_eq!(on_console, whole);
    assert_eq!(whole["issuer"], h.idp.issuer);
    assert_eq!(
        (&whole["total"], &whole["max_accounts"]),
        (&json!(5), &json!(5_000))
    );
    let states: Vec<_> = whole["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["external_id"].as_str().unwrap(),
                a["state"].as_str().unwrap(),
                &a["held"],
            )
        })
        .collect();
    let (no, yes) = (json!(false), json!(true));
    assert_eq!(
        states,
        [
            (ALICE, "active", &no),
            ("b", "inactive", &no),
            ("c", "active", &yes),
            ("d", "deleted", &no),
            ("e", "active", &no),
        ]
    );
    let first = &whole["accounts"][0];
    let members: Vec<&String> = first.as_object().unwrap().keys().collect();
    assert_eq!(
        members.len(),
        11,
        "the reference names the members: {members:?}"
    );
    assert_eq!(first["id"], ids[0].as_str());
    assert_eq!(first["user_name"], name_of(ALICE));

    // Page by page, the same accounts.
    let mut paged = Vec::new();
    let mut cursor = String::new();
    loop {
        let page = admin_get(&h, &format!("{path}?limit=2{cursor}")).await;
        paged.extend(page["accounts"].as_array().unwrap().clone());
        match page["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(&json!(paged), &whole["accounts"]);

    let refusal = |query: &'static str| {
        let req = client()
            .get(h.admin.url(&format!("{path}?{query}")))
            .bearer_auth(ADMIN);
        async move {
            let r = req.send().await.unwrap();
            (
                r.status().as_u16(),
                r.json::<Value>().await.unwrap()["code"].clone(),
            )
        }
    };
    assert_eq!(refusal("limit=0").await, (400, json!("invalid_request")));
    assert_eq!(refusal("limit=1001").await, (400, json!("invalid_request")));
    assert_eq!(refusal("cursor=x").await, (400, json!("invalid_cursor")));

    // Not for the role `viewer`, and not without the section.
    h.idp.claims(|c| {
        c.insert(CLAIM.into(), json!(ALICE));
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let viewer = h.sign_in().await;
    let csrf = h.csrf(&viewer).await;
    let r = h
        .session_req(reqwest::Method::GET, path, &viewer)
        .header(super::super::super::super::CSRF_HEADER, csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let refused: Value = r.json().await.unwrap();
    assert_eq!(refused["code"], "admin_role_insufficient", "{refused}");
    drop(p);
    let h = restart(h, |cfg| cfg.admin_ui.scim = None).await;
    let r = client()
        .get(h.admin.url(path))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "not_found");
}

/// `GET /admin/console/groups`, and the groups that `GET /admin/console/accounts` shows of each
/// person: what the provider cannot read, page by page, for an admin of the platform only.
#[tokio::test]
async fn an_admin_reads_the_groups_and_nobody_else_does() {
    use super::group_tests::{group, group_digest};
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    let path = "/admin/console/groups";
    let empty = admin_get(&h, path).await;
    assert_eq!(
        empty,
        json!({
            "issuer": h.idp.issuer, "groups": [], "total": 0, "max_groups": 500,
            "members": 0, "max_members": 20_000, "next_cursor": null,
        })
    );
    let alice = p.made(ALICE).await;
    let bob = p.made("b").await;
    let mut ids = Vec::new();
    for (n, (external_id, members)) in [
        (Some("g-0"), vec![alice.as_str(), bob.as_str()]),
        (None, vec![alice.as_str()]),
        (Some("g-2"), vec![]),
    ]
    .into_iter()
    .enumerate()
    {
        h.clock.advance(Duration::from_secs(1));
        let name = format!("Group {n}");
        ids.push(p.made_group(&name, external_id, &members).await);
    }
    // A list that was left out marks the group. Only an admin sees that.
    let mut body = group("Group 2", Some("g-2"), &[]);
    body.as_object_mut().unwrap().remove("members");
    let a = p.put_group(&ids[2], &body).await;
    assert_eq!((a.status, a.body.get("incomplete")), (200, None));

    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let on_console = h
        .session_req(reqwest::Method::GET, path, &session)
        .header(super::super::super::super::CSRF_HEADER, csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(on_console.status(), StatusCode::OK);
    let whole = admin_get(&h, path).await;
    assert_eq!(on_console.json::<Value>().await.unwrap(), whole);
    assert_eq!((&whole["total"], &whole["members"]), (&json!(3), &json!(3)));
    let shown = |n: usize| whole["groups"][n].clone();
    let first = shown(0);
    assert_eq!(
        first,
        json!({
            "id": ids[0],
            "display_name": "Group 0",
            "external_id": "g-0",
            "incomplete": false,
            "members": 2,
            "created_at": first["created_at"],
            "updated_at": first["created_at"],
            "records_digest": group_digest(&h, &ids[0]),
        })
    );
    assert_eq!(
        (&shown(1)["external_id"], &shown(1)["members"]),
        (&Value::Null, &json!(1))
    );
    assert_eq!(
        (&shown(2)["incomplete"], &shown(2)["members"]),
        (&json!(true), &json!(0))
    );
    // The groups of a person.
    let of = |id: usize, name: &str| json!({"id": ids[id], "display_name": name});
    assert_eq!(
        seen(&h, ALICE).await["groups"],
        json!([of(0, "Group 0"), of(1, "Group 1")])
    );
    assert_eq!(seen(&h, "b").await["groups"], json!([of(0, "Group 0")]));

    // Page by page, the same groups. A cursor of another list is refused.
    let mut paged = Vec::new();
    let mut cursor = String::new();
    loop {
        let page = admin_get(&h, &format!("{path}?limit=2{cursor}")).await;
        paged.extend(page["groups"].as_array().unwrap().clone());
        match page["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(&json!(paged), &whole["groups"]);
    let status = |path: String, token: &'static str| {
        let req = client().get(h.admin.url(&path)).bearer_auth(token);
        async move { req.send().await.unwrap().status().as_u16() }
    };
    let accounts = "/admin/console/accounts";
    assert_eq!(status(format!("{path}?limit=0"), ADMIN).await, 400);
    assert_eq!(status(format!("{path}?limit=1001"), ADMIN).await, 400);
    assert_eq!(status(format!("{path}?cursor=x"), ADMIN).await, 400);
    assert_eq!(
        status(format!("{accounts}?limit=2{cursor}"), ADMIN).await,
        400
    );
    assert_eq!(status(path.to_owned(), TOKEN).await, 401);

    // Not for the role `viewer`, and not without the section.
    h.idp.claims(|c| {
        c.insert(CLAIM.into(), json!(ALICE));
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let viewer = h.sign_in().await;
    let csrf = h.csrf(&viewer).await;
    let r = h
        .session_req(reqwest::Method::GET, path, &viewer)
        .header(super::super::super::super::CSRF_HEADER, csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    drop(p);
    let h = restart(h, |cfg| cfg.admin_ui.scim = None).await;
    let r = client()
        .get(h.admin.url(path))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}
