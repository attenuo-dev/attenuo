//! The tenant views of the console (ADR-0039 sections 4 and 9), end to end against
//! the test provider of the parent module, with tenancy on through the test-only constructor:
//! a sign-in's roles come from the platform's mappings (`scope = "platform"`, `tenant =
//! "default"`) and from each tenant's own `[[console_roles]]`; `whoami` lists exactly the
//! tenants the caller has a role in; the console mounts the tenants' admin routes with its own
//! gate (CSRF, `Origin`, step-up and the role of that tenant); a tenant without a role answers
//! as an unknown tenant; a platform admin's session gets into a tenant only through an access,
//! which `whoami` shows with its end. Every tenant has the same agent id, upstream name and
//! provider, and the user is one account, so a key collision between tenants would show.

use super::scim_tests::{digest, file};
use super::*;

mod revoke_place_tests;

/// The tenants' policy, with an id of the tenant's own.
fn tenant_files(name: &str, console_roles: &str) -> String {
    format!(
        "display_name = \"{name}\"\n\
         [policy]\npolicies_path = \"policies.cedar\"\n\
         [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{}\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n\
         {console_roles}",
        "b".repeat(64)
    )
}

/// A server with tenancy on: `alpha` maps the claim `team` = `alpha-ops` to `admin`, `beta`
/// maps `groups` = `staff` to `viewer`, `gamma` maps `groups` = `gamma-ops` to `admin`. The
/// platform's mappings: `groups` = `staff` gives `operator` in the default tenant,
/// `platform-viewers` the platform's `viewer`, and the parent's `attenuo-admins` the platform's
/// `admin`; the platform lets tenants map `team` and `groups`. `alpha` also has an operator
/// token. `off` (disabled) and `nokey` (no signing key) map `groups` = `staff` to `admin`, which
/// gives nobody a role: they serve no route.
pub(super) async fn start(alpha_token: &str) -> H {
    start_with(alpha_token, None).await
}

/// Take the console role of `alpha` out of its file, and reload the tenants.
pub(super) async fn take_alphas_role_away(h: &H) {
    let file = h
        .dir
        .path()
        .join("tenants/alpha")
        .join(crate::tenancy::spec::TENANT_FILE);
    let text = std::fs::read_to_string(&file).unwrap();
    let start = text.find("[[console_roles]]").unwrap();
    let end = text[start..].find("[[operators]]").unwrap() + start;
    std::fs::write(&file, format!("{}{}", &text[..start], &text[end..])).unwrap();
    let r = client()
        .post(h.admin.url("/admin/tenants/reload"))
        .bearer_auth(ADMIN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{:?}", r.text().await);
}

/// [`start`], with `[admin_ui.scim]` accepted when it is given.
async fn start_with(alpha_token: &str, scim: Option<crate::config::ConsoleScimSection>) -> H {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new();
    let secret = format!("s{}", hex::encode(super::super::random32()));
    let idp = Idp::start(clock.clone(), &secret).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = config(dir.path(), addr, &idp.issuer, &secret);
    cfg.admin_ui.oidc.as_mut().unwrap().roles.push(
        serde_json::from_value(json!({
            "claim": "groups", "value": "staff", "tenant": "default", "role": "operator",
        }))
        .unwrap(),
    );
    cfg.admin_ui.oidc.as_mut().unwrap().roles.push(
        serde_json::from_value(json!({
            "claim": "groups", "value": "platform-viewers", "scope": "platform", "role": "viewer",
        }))
        .unwrap(),
    );
    if scim.is_some() {
        // The file that an operators reload reads.
        let path = dir.path().join("attenuo.toml");
        std::fs::write(&path, "").unwrap();
        cfg.source_path = Some(path);
    }
    cfg.admin_ui.scim = scim;
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let (tenants, keys) = (root.join("tenants"), root.join("keys"));
    std::fs::create_dir(&keys).unwrap();
    let roles = |claim: &str, value: &str, role: &str| {
        format!("[[console_roles]]\nclaim = \"{claim}\"\nvalue = \"{value}\"\nrole = \"{role}\"\n")
    };
    for (name, mapping) in [
        ("alpha", roles("team", "alpha-ops", "admin")),
        ("beta", roles("groups", "staff", "viewer")),
        ("gamma", roles("groups", "gamma-ops", "admin")),
        (
            "off",
            format!("enabled = false\n{}", roles("groups", "staff", "admin")),
        ),
        ("nokey", roles("groups", "staff", "admin")),
    ] {
        let d = tenants.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("policies.cedar"),
            format!("@id(\"{name}-rule\")\npermit (principal, action, resource);\n"),
        )
        .unwrap();
        let operators = if name == "alpha" {
            format!(
                "[[operators]]\nname = \"ann\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n",
                crate::operators::token_sha256_hex(alpha_token)
            )
        } else {
            String::new()
        };
        std::fs::write(
            d.join(crate::tenancy::spec::TENANT_FILE),
            tenant_files(name, &format!("{mapping}{operators}")),
        )
        .unwrap();
    }
    cfg.admin_ui.oidc.as_mut().unwrap().tenant_claims = vec!["team".into(), "groups".into()];
    // A directory where the signing key should be: unreadable, so `nokey` has no keys.
    std::fs::create_dir_all(keys.join("nokey").join("signing.pem")).unwrap();
    let mut with = cfg.clone();
    with.server.public_url = Some("https://attenuo.example".into());
    with.admin.serve_on_main_listener = true;
    with.dev.allow_root_mint_off_loopback = true;
    with.tenancy = Some(crate::config::TenancySection {
        enabled: true,
        directory: Some(tenants),
        keys_directory: Some(keys),
        egress_allow: vec!["mcp.example.com".into()],
        ..crate::config::TenancySection::default()
    });
    let state = Arc::new(
        AppState::on_enabled_store_for_tests(
            &with,
            clock.clone(),
            crate::state::Storage::Sqlite(None),
            None,
        )
        .unwrap(),
    );
    let oidc = state.console_oidc().expect("sign-in is on").clone();
    let console = spawn_router_on(listener, crate::admin_ui::router(state.clone(), &cfg))
        .await
        .unwrap();
    let main = spawn_router(crate::router(state.clone(), Vec::new(), &cfg))
        .await
        .unwrap();
    let admin = spawn_router(crate::admin_router(state.clone()))
        .await
        .unwrap();
    H {
        idp,
        state,
        oidc,
        clock,
        console,
        main,
        admin,
        origin: format!("http://localhost:{}", cfg.admin_ui.listen.port()),
        cfg,
        dir,
    }
}

impl H {
    /// A request of `session` with its CSRF token, and `Origin` and JSON on a `POST`.
    async fn with_session(
        &self,
        method: reqwest::Method,
        path: &str,
        session: &str,
        body: Option<Value>,
    ) -> (StatusCode, AxHeaders, Value) {
        let csrf = self.csrf(session).await;
        let mut req = self
            .session_req(method, path, session)
            .header(super::super::CSRF_HEADER, csrf);
        if let Some(b) = body {
            req = req.header("origin", &self.origin).json(&b);
        }
        let r = req.send().await.unwrap();
        let status = r.status();
        let headers = r.headers().clone();
        (status, headers, r.json().await.unwrap_or(Value::Null))
    }
}

/// What an answer is made of, to compare one with an unknown tenant's: status, the headers
/// but the date, and the body.
fn shape(
    status: StatusCode,
    headers: &AxHeaders,
    body: &Value,
) -> (StatusCode, Vec<String>, Value) {
    let mut h: Vec<String> = headers
        .iter()
        .filter(|(k, _)| *k != header::DATE)
        .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap_or("?")))
        .collect();
    h.sort();
    (status, h, body.clone())
}

/// A session's roles are its claims under the mappings in force, each in its own place: the
/// default tenant's from `tenant = "default"`, another tenant's from its own
/// `[[console_roles]]` (on a claim the platform's mappings do not read, which the session
/// keeps all the same). `whoami` names those tenants and no other; each tenant's routes take
/// that tenant's role; a tenant without one answers as a tenant that does not exist, the
/// whole answer; the CSRF, `Origin` and step-up rules hold under the prefix; an action's
/// record is in its own tenant's chain only; no platform route is reached.
#[tokio::test]
async fn a_session_reaches_each_tenant_its_claims_map_and_no_other() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK, "{who}");
    assert_eq!(
        who["roles"],
        json!({"platform": null, "tenants": [
            {"tenant": "alpha", "role": "admin", "access_until": null},
            {"tenant": "beta", "role": "viewer", "access_until": null},
            {"tenant": "default", "role": "operator", "access_until": null},
        ]})
    );
    assert!(!who.to_string().contains("gamma"), "{who}");

    // Each tenant's reads with its role; gamma and an unknown tenant alike.
    for path in [
        "/t/alpha/admin/audit",
        "/t/beta/admin/policies",
        "/admin/audit",
    ] {
        let (st, _, v) = h
            .with_session(reqwest::Method::GET, path, &session, None)
            .await;
        assert_eq!(st, StatusCode::OK, "{path}: {v}");
    }
    let (st, _, v) = h
        .with_session(
            reqwest::Method::GET,
            "/t/beta/admin/policies",
            &session,
            None,
        )
        .await;
    assert!(
        v.to_string().contains("beta-rule") && !v.to_string().contains("alpha-rule"),
        "{v}"
    );
    for path in ["/audit", "/policies"] {
        let (s1, h1, b1) = h
            .with_session(
                reqwest::Method::GET,
                &format!("/t/gamma/admin{path}"),
                &session,
                None,
            )
            .await;
        let (s2, h2, b2) = h
            .with_session(
                reqwest::Method::GET,
                &format!("/t/nosuch/admin{path}"),
                &session,
                None,
            )
            .await;
        assert_eq!(s1, StatusCode::NOT_FOUND, "{b1}");
        assert_eq!(b1["code"], "tenant_unknown");
        assert_eq!(shape(s1, &h1, &b1), shape(s2, &h2, &b2));
    }
    let _ = st;

    // Writes: alpha's admin reloads alpha's policies; beta's viewer may not.
    let (st, _, v) = h
        .with_session(
            reqwest::Method::POST,
            "/t/beta/admin/policies/reload",
            &session,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "admin_role_insufficient");
    let (st, _, v) = h
        .with_session(
            reqwest::Method::POST,
            "/t/alpha/admin/policies/reload",
            &session,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["audit_id"]
        .as_str()
        .expect("the reload's record")
        .to_owned();
    // Its record is in alpha's chain, and in no other.
    for (path, there) in [
        ("/t/alpha/admin/audit?limit=100", true),
        ("/t/beta/admin/audit?limit=100", false),
        ("/admin/audit?limit=100", false),
    ] {
        let (st, _, v) = h
            .with_session(reqwest::Method::GET, path, &session, None)
            .await;
        assert_eq!(st, StatusCode::OK, "{path}: {v}");
        assert_eq!(v.to_string().contains(&id), there, "{path}: {v}");
    }

    // The CSRF header, `Origin` and JSON under the prefix, as without one.
    let csrf = h.csrf(&session).await;
    let r = h
        .session_req(reqwest::Method::GET, "/t/alpha/admin/audit", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["code"],
        "console_csrf_mismatch"
    );
    // Without the token, a tenant the session does not reach still answers as one that does
    // not exist: the CSRF refusal would tell it apart.
    let mut answers = Vec::new();
    for path in ["/t/gamma/admin/audit", "/t/nosuch/admin/audit"] {
        let r = h
            .session_req(reqwest::Method::GET, path, &session)
            .send()
            .await
            .unwrap();
        let (st, headers) = (r.status(), r.headers().clone());
        let body = r.json::<Value>().await.unwrap();
        answers.push(shape(st, &headers, &body));
    }
    assert_eq!(answers[0], answers[1]);
    let r = h
        .session_req(
            reqwest::Method::POST,
            "/t/alpha/admin/policies/reload",
            &session,
        )
        .header(super::super::CSRF_HEADER, &csrf)
        .header("origin", "http://localhost:1")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["code"],
        "console_origin_mismatch"
    );

    // No platform route: the platform's role is not this session's.
    let (st, _, v) = h
        .with_session(reqwest::Method::GET, "/admin/tenants", &session, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["code"], "tenant_unknown");

    // Step-up under the prefix: an old sign-in is sent to the provider.
    h.clock.advance(Duration::from_secs(301));
    let (st, _, v) = h
        .with_session(
            reqwest::Method::POST,
            "/t/alpha/admin/policies/reload",
            &session,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["code"], "step_up_required");
}

/// A bearer on a tenant's path of the console is answered as on the admin API: the tenant's
/// own operator reaches its tenant, and `whoami` there names it, as does its readiness; under
/// another tenant's path the operator's token, and a token that is nobody's, answer as an
/// unknown tenant (not `401`, which would tell the tenant exists).
#[tokio::test]
async fn a_bearer_on_a_tenant_path_of_the_console_answers_as_the_admin_api() {
    let token = format!("alpha-op-{}", hex::encode(super::super::random32()));
    let h = start(&token).await;
    let get = |path: &str, token: &str| client().get(h.url(path)).bearer_auth(token).send();
    let r = get("/t/alpha/admin/whoami", &token).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let who: Value = r.json().await.unwrap();
    assert_eq!(
        who["roles"],
        json!({"platform": null, "tenants": [
            {"tenant": "alpha", "role": "admin", "access_until": null},
        ]})
    );
    assert_eq!(
        get("/t/alpha/admin/audit", &token).await.unwrap().status(),
        StatusCode::OK
    );
    // A tenant's readiness is served on the console as on the admin API.
    let r = get("/t/alpha/admin/readyz", &token).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ready: Value = r.json().await.unwrap();
    assert_eq!(ready["checks"]["keys"], "ok");
    let r = get("/t/beta/admin/readyz", &token).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let nobody = format!("nobody-{}", hex::encode(super::super::random32()));
    let unknown = get("/t/nosuch/admin/audit", &nobody).await.unwrap();
    let (us, uh) = (unknown.status(), unknown.headers().clone());
    let ub: Value = unknown.json().await.unwrap();
    for t in [&token, &nobody] {
        let r = get("/t/beta/admin/audit", t).await.unwrap();
        let (s, hd) = (r.status(), r.headers().clone());
        let b: Value = r.json().await.unwrap();
        assert_eq!(shape(s, &hd, &b), shape(us, &uh, &ub));
        assert_eq!(b["code"], "tenant_unknown");
    }
    // `[admin] token`: the platform's admin and the default tenant's, and no other tenant.
    let r = get("/admin/whoami", ADMIN).await.unwrap();
    let who: Value = r.json().await.unwrap();
    assert_eq!(
        who["roles"],
        json!({"platform": "admin", "tenants": [
            {"tenant": "default", "role": "admin", "access_until": null},
        ]})
    );
}

/// A platform admin's session lists the tenants and gets into one only through an access: its
/// record goes to that tenant's chain, `whoami` then names the tenant with `access_until`, the
/// session reaches the tenant's routes until the hour is over, and another session of the
/// same account holds none of it. From an old sign-in, the access needs a step-up.
#[tokio::test]
async fn a_platform_admins_session_gets_into_a_tenant_only_by_an_access() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([ADMINS]));
    });
    let session = h.sign_in().await;
    let other = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert_eq!(who["roles"], json!({"platform": "admin", "tenants": []}));
    let (st, _, v) = h
        .with_session(reqwest::Method::GET, "/admin/tenants", &session, None)
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["alpha", "beta", "gamma", "nokey", "off"]);
    let (st, _, _) = h
        .with_session(reqwest::Method::GET, "/t/beta/admin/audit", &session, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, v) = h
        .with_session(
            reqwest::Method::POST,
            "/admin/tenants/beta/access",
            &session,
            Some(json!({"reason": "incident 7"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let until = v["expires_at"].as_str().unwrap().to_owned();
    let id = v["audit_id"].as_str().unwrap().to_owned();
    let (_, who) = h.whoami(&session).await;
    assert_eq!(
        who["roles"]["tenants"],
        json!([{"tenant": "beta", "role": "admin", "access_until": until}])
    );
    let (st, _, v) = h
        .with_session(
            reqwest::Method::GET,
            "/t/beta/admin/audit?limit=100",
            &session,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v.to_string().contains(&id), "{v}");
    for path in ["/t/alpha/admin/audit?limit=100", "/t/gamma/admin/audit"] {
        let (st, _, _) = h
            .with_session(reqwest::Method::GET, path, &session, None)
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path}");
    }
    // Another session of the same account: no access.
    let (_, who) = h.whoami(&other).await;
    assert_eq!(who["roles"]["tenants"], json!([]));
    let (st, _, _) = h
        .with_session(reqwest::Method::GET, "/t/beta/admin/audit", &other, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // The hour, in steps that keep the session alive: at its end the tenant is gone from
    // `whoami` and its routes.
    for _ in 0..5 {
        h.clock.advance(Duration::from_secs(600));
        let (_, who) = h.whoami(&session).await;
        assert_eq!(who["roles"]["tenants"][0]["tenant"], "beta", "{who}");
    }
    h.clock.advance(Duration::from_secs(600));
    let (_, who) = h.whoami(&session).await;
    assert_eq!(who["roles"]["tenants"], json!([]), "{who}");
    let (st, _, _) = h
        .with_session(reqwest::Method::GET, "/t/beta/admin/audit", &session, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let session = h.sign_in().await;
    // An old sign-in asks for a step-up before an access.
    h.clock.advance(Duration::from_secs(301));
    let (st, _, v) = h
        .with_session(
            reqwest::Method::POST,
            "/admin/tenants/beta/access",
            &session,
            Some(json!({"reason": "incident 8"})),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["code"], "step_up_required");
}

/// With tenancy off nothing of this shows: `whoami` has no `roles` member, and the console
/// mounts no tenant route.
#[tokio::test]
async fn with_tenancy_off_the_console_has_no_tenant_views() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK);
    assert!(who.get("roles").is_none(), "{who}");
    assert!(who.get("scope").is_none(), "{who}");
    for path in ["/t/alpha/admin/whoami", "/admin/tenants"] {
        let r = client()
            .get(h.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

/// The session id of a session cookie's value, as the store keys it.
fn session_key(cookie: &str) -> [u8; 32] {
    super::super::sha256(&session_id(cookie))
}

/// Unprefixed `whoami` takes its top-level role and its scope from one place: the platform's
/// role when the session has one, else the default tenant's, else the first tenant's by name;
/// `roles` lists every place. A higher role elsewhere does not lift the top-level one.
#[tokio::test]
async fn whoami_takes_its_role_and_scope_from_one_place() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    // A platform viewer who is alpha's admin: the platform's viewer, not alpha's admin.
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["platform-viewers"]));
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert_eq!(who["role"], "viewer", "{who}");
    assert_eq!(
        who["scope"],
        json!({"platform": true, "tenant": null}),
        "{who}"
    );
    assert_eq!(
        who["roles"],
        json!({"platform": "viewer", "tenants": [
            {"tenant": "alpha", "role": "admin", "access_until": null},
        ]})
    );
    // No platform role: the default tenant's operator, not alpha's admin.
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert_eq!(who["role"], "operator", "{who}");
    assert_eq!(
        who["scope"],
        json!({"platform": false, "tenant": "default"}),
        "{who}"
    );
    assert_eq!(who["roles"]["platform"], Value::Null);
    assert_eq!(
        who["roles"]["tenants"].as_array().unwrap().len(),
        3,
        "{who}"
    );
    // Neither: the first tenant by name.
    h.idp.claims(|c| {
        c.remove("groups");
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert_eq!(who["role"], "admin", "{who}");
    assert_eq!(
        who["scope"],
        json!({"platform": false, "tenant": "alpha"}),
        "{who}"
    );
}

/// A session made with another issuer or client id than the configured one reaches no tenant,
/// whatever its claims map to there. One with no client id stored does.
#[tokio::test]
async fn a_session_of_another_issuer_or_client_id_reaches_no_tenant() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let audit = || async {
        let r = h
            .session_req(reqwest::Method::GET, "/t/alpha/admin/audit", &session)
            .header(super::super::CSRF_HEADER, &csrf)
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let (st, v) = audit().await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let set = |issuer: &str, client: Option<&str>| {
        rusqlite::Connection::open(&h.cfg.audit.sqlite_path)
            .unwrap()
            .execute(
                "UPDATE console_sessions SET issuer = ?1, client_id = ?2",
                rusqlite::params![issuer, client],
            )
            .unwrap();
    };
    let oidc = h.cfg.admin_ui.oidc.as_ref().unwrap();
    for (issuer, client) in [
        (oidc.issuer.as_str(), Some("another")),
        ("https://other.example", Some(oidc.client_id.as_str())),
        ("https://other.example", None),
    ] {
        set(issuer, client);
        let (st, v) = audit().await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{issuer} {client:?}: {v}");
        assert_eq!(v["code"], "tenant_unknown", "{issuer} {client:?}: {v}");
    }
    set(&oidc.issuer, None);
    let (st, v) = audit().await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

/// Under the prefix of a tenant other than the default, a cookie of no session, or a session
/// with no role there, answers exactly as a tenant that does not exist, for a read and for a
/// write, whatever else is wrong with the request (no `Origin`, another content type, no CSRF
/// token), and the session is not touched. A session with a role there still gets the
/// `Origin`, content type and CSRF answers; without a prefix, those rules answer as before.
#[tokio::test]
async fn a_tenant_the_session_does_not_reach_answers_as_unknown_before_any_write() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let made_up = h.made_cookie(super::super::random32());
    let now = || h.state.now().unix_timestamp();
    let before = h
        .oidc
        .sessions
        .peek(session_key(&session), ANYONE, now())
        .await
        .unwrap()
        .unwrap();
    // Past the touch interval, so any touch would write `last_seen`.
    h.clock.advance(Duration::from_secs(
        u64::try_from(super::super::TOUCH_EVERY_SECONDS).unwrap() + 1,
    ));

    // What each case sends: method, path under the tenant's prefix, Origin, content type and
    // CSRF token.
    struct Case<'a> {
        name: &'a str,
        cookie: &'a str,
        method: reqwest::Method,
        path: &'a str,
        origin: Option<&'a str>,
        json: bool,
        csrf: Option<&'a str>,
    }
    let send = |c: &Case, tenant: &str| {
        let mut r = h.session_req(
            c.method.clone(),
            &format!("/t/{tenant}/admin{}", c.path),
            c.cookie,
        );
        if let Some(o) = c.origin {
            r = r.header("origin", o);
        }
        if let Some(t) = c.csrf {
            r = r.header(super::super::CSRF_HEADER, t);
        }
        if c.method == reqwest::Method::POST {
            r = if c.json {
                r.json(&json!({}))
            } else {
                r.header("content-type", "text/plain").body("{}")
            };
        }
        r.send()
    };
    let origin = h.origin.as_str();
    let get = reqwest::Method::GET;
    let post = reqwest::Method::POST;
    let cases = [
        Case {
            name: "made-up cookie, read",
            cookie: &made_up,
            method: get.clone(),
            path: "/audit",
            origin: None,
            json: false,
            csrf: Some(&csrf),
        },
        Case {
            name: "made-up cookie, write",
            cookie: &made_up,
            method: post.clone(),
            path: "/policies/reload",
            origin: Some(origin),
            json: true,
            csrf: Some(&csrf),
        },
        Case {
            name: "made-up cookie, write without Origin",
            cookie: &made_up,
            method: post.clone(),
            path: "/policies/reload",
            origin: None,
            json: true,
            csrf: Some(&csrf),
        },
        Case {
            name: "no role, read",
            cookie: &session,
            method: get.clone(),
            path: "/audit",
            origin: None,
            json: false,
            csrf: Some(&csrf),
        },
        Case {
            name: "no role, read without CSRF",
            cookie: &session,
            method: get.clone(),
            path: "/policies",
            origin: None,
            json: false,
            csrf: None,
        },
        Case {
            name: "no role, write",
            cookie: &session,
            method: post.clone(),
            path: "/policies/reload",
            origin: Some(origin),
            json: true,
            csrf: Some(&csrf),
        },
        Case {
            name: "no role, write without Origin",
            cookie: &session,
            method: post.clone(),
            path: "/policies/reload",
            origin: None,
            json: true,
            csrf: Some(&csrf),
        },
        Case {
            name: "no role, write with another Origin",
            cookie: &session,
            method: post.clone(),
            path: "/policies/reload",
            origin: Some("http://localhost:1"),
            json: true,
            csrf: Some(&csrf),
        },
        Case {
            name: "no role, write as text",
            cookie: &session,
            method: post.clone(),
            path: "/policies/reload",
            origin: Some(origin),
            json: false,
            csrf: Some(&csrf),
        },
        Case {
            name: "no role, write without CSRF",
            cookie: &session,
            method: post.clone(),
            path: "/policies/reload",
            origin: Some(origin),
            json: true,
            csrf: None,
        },
        Case {
            name: "no role, dry run without Origin",
            cookie: &session,
            method: post.clone(),
            path: "/policies/evaluate",
            origin: None,
            json: false,
            csrf: None,
        },
    ];
    for c in &cases {
        let mut answers = Vec::new();
        for tenant in ["gamma", "nosuch"] {
            let r = send(c, tenant).await.unwrap();
            let (st, hd) = (r.status(), r.headers().clone());
            let body: Value = r.json().await.unwrap();
            answers.push(shape(st, &hd, &body));
        }
        assert_eq!(
            answers[0].0,
            StatusCode::NOT_FOUND,
            "{}: {:?}",
            c.name,
            answers[0]
        );
        assert_eq!(answers[0].2["code"], "tenant_unknown", "{}", c.name);
        assert_eq!(answers[0], answers[1], "{}", c.name);
    }
    let after = h
        .oidc
        .sessions
        .peek(session_key(&session), ANYONE, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.last_seen, before.last_seen,
        "a refused request touched the session"
    );

    // A tenant the session reaches (alpha's admin, beta's viewer), and the default paths: the
    // rules answer as before.
    for (prefix, path) in [
        ("/t/alpha/admin", "/policies/reload"),
        ("/t/beta/admin", "/policies/reload"),
        ("", "/admin/policies/reload"),
    ] {
        let full = format!("{prefix}{path}");
        let full = full.replace("/admin/admin", "/admin");
        let base = |m: reqwest::Method| h.session_req(m, &full, &session);
        let r = base(post.clone())
            .header(super::super::CSRF_HEADER, &csrf)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{full}");
        assert_eq!(
            r.json::<Value>().await.unwrap()["code"],
            "console_origin_mismatch"
        );
        let r = base(post.clone())
            .header("origin", origin)
            .header(super::super::CSRF_HEADER, &csrf)
            .header("content-type", "text/plain")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "{full}");
        let r = base(post.clone())
            .header("origin", origin)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{full}");
        assert_eq!(
            r.json::<Value>().await.unwrap()["code"],
            "console_csrf_mismatch"
        );
    }
    // A made-up cookie without a prefix is still `401`, and so is no credential under one.
    let r = h
        .session_req(get.clone(), "/admin/audit", &made_up)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = client()
        .get(h.url("/t/gamma/admin/audit"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

/// A tenant whose `[[console_roles]]` read a claim the platform does not list in
/// `tenant_claims` is served all the same (its operator's token works), gives no console role,
/// and `GET /admin/tenants` shows why.
#[tokio::test]
async fn a_tenant_mapping_an_unlisted_claim_gives_no_role_and_still_serves() {
    let token = format!("alpha-op-{}", hex::encode(super::super::random32()));
    let h = start(&token).await;
    // Alpha now maps `email`, which the platform does not list.
    let file = h
        .dir
        .path()
        .join("tenants/alpha")
        .join(crate::tenancy::spec::TENANT_FILE);
    let text = std::fs::read_to_string(&file)
        .unwrap()
        .replace("claim = \"team\"", "claim = \"email\"")
        .replace("value = \"alpha-ops\"", "value = \"ann@example.com\"");
    std::fs::write(&file, text).unwrap();
    let r = client()
        .post(h.admin.url("/admin/tenants/reload"))
        .bearer_auth(ADMIN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{:?}", r.text().await);
    h.idp.claims(|c| {
        c.insert("email".into(), json!("ann@example.com"));
        c.insert("groups".into(), json!(["staff"]));
    });
    let session = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert!(!who.to_string().contains("alpha"), "{who}");
    let (st, _, _) = h
        .with_session(reqwest::Method::GET, "/t/alpha/admin/audit", &session, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // Still served: its operator reaches it.
    let r = client()
        .get(h.url("/t/alpha/admin/audit"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = client()
        .get(h.admin.url("/admin/tenants"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alpha = v["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "alpha")
        .unwrap();
    let why = alpha["console_roles_refused"].as_str().expect("the reason");
    assert!(
        why.contains("\"email\"") && why.contains("[\"team\", \"groups\"]"),
        "{why}"
    );
    let beta = v["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "beta")
        .unwrap();
    assert_eq!(beta["console_roles_refused"], Value::Null);
}

/// When sessions whose roles all come from tenant files hold seven eighths of the session
/// table, another such sign-in is refused with its own text and counted; a sign-in with a
/// role from the platform's own config (on the platform only, or in the default tenant) still
/// gets in.
#[tokio::test]
async fn tenant_only_sign_ins_stop_at_their_share_of_the_session_table() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    let now = h.state.now().unix_timestamp();
    let share = super::super::sessions::tenant_share(super::super::MAX_SESSIONS);
    for n in 0..share {
        let n = u32::try_from(n).unwrap();
        let mut state = [0u8; 32];
        state[..4].copy_from_slice(&n.to_be_bytes());
        let sign_in = attenuo_audit::ConsoleSignIn {
            state_sha256: state,
            started_at: now,
            counters: attenuo_audit::SignInCounters::default(),
        };
        let mut id = state;
        id[31] = 1;
        h.oidc
            .sessions
            .finish(
                sign_in,
                attenuo_audit::ConsoleSession {
                    id_sha256: id,
                    issuer: h.idp.issuer.clone(),
                    subject: format!("filler-{n}"),
                    display: format!("filler {n}"),
                    claims: serde_json::Map::new(),
                    role: "viewer".into(),
                    csrf_sha256: id,
                    auth_time: Some(now),
                    acr: None,
                    created_at: now,
                    last_seen: now,
                    expires_at: now + 3600,
                    external_id: None,
                    client_id: None,
                },
                now,
                true,
            )
            .await
            .unwrap();
    }
    assert!(!h
        .state
        .metrics
        .render()
        .contains("console_tenant_sessions_refused_total"));
    // alpha's admin only: refused.
    h.idp.claims(|c| {
        c.remove("groups");
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let (st, code, text) = h.sign_in_refused().await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{text}");
    assert_eq!(code, "console_sessions_full");
    assert!(text.contains("tenant roles"), "{text}");
    assert!(h
        .state
        .metrics
        .render()
        .contains("attenuo_console_tenant_sessions_refused_total 1"));
    // A role on the platform only: in.
    h.idp.claims(|c| {
        c.remove("team");
        c.insert("groups".into(), json!(["platform-viewers"]));
    });
    let session = h.sign_in().await;
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(who["roles"], json!({"platform": "viewer", "tenants": []}));
    // The default tenant's role comes from the platform's config: in.
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
    });
    let session = h.sign_in().await;
    let (st, _) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK);
}

/// A tenant's mappings count while the tenant is served only: `off` (disabled) and `nokey`
/// (no signing key) map the session's claim to `admin`, and the session has no role there,
/// in `whoami` or on their paths. When a tenants reload removes the only mapping a session's
/// roles came from, a request under a tenant's prefix answers as an unknown tenant and writes
/// nothing, and its next unprefixed request ends it.
#[tokio::test]
async fn only_a_served_tenants_mappings_give_a_role_and_a_reload_can_end_a_session() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::random32())
    ))
    .await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
    });
    let session = h.sign_in().await;
    let (_, who) = h.whoami(&session).await;
    assert_eq!(
        who["roles"]["tenants"],
        json!([
            {"tenant": "beta", "role": "viewer", "access_until": null},
            {"tenant": "default", "role": "operator", "access_until": null},
        ])
    );
    for path in ["/t/off/admin/audit", "/t/nokey/admin/audit"] {
        let (st, _, v) = h
            .with_session(reqwest::Method::GET, path, &session, None)
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path}: {v}");
    }

    // A session whose one role is alpha's.
    h.idp.claims(|c| {
        c.remove("groups");
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(who["roles"]["tenants"][0]["tenant"], "alpha", "{who}");
    take_alphas_role_away(&h).await;
    let key = session_key(&session);
    let now = h.state.now().unix_timestamp();
    assert!(h
        .oidc
        .sessions
        .peek(key, ANYONE, now)
        .await
        .unwrap()
        .is_some());
    // Under a tenant's prefix, a session with no role anywhere answers as an unknown tenant,
    // and that request writes nothing: the session is still there.
    let r = h
        .session_req(reqwest::Method::GET, "/t/alpha/admin/audit", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "tenant_unknown");
    assert!(h
        .oidc
        .sessions
        .peek(key, ANYONE, now)
        .await
        .unwrap()
        .is_some());
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{who}");
    assert_eq!(who["code"], "console_session_invalid");
    assert!(h
        .oidc
        .sessions
        .peek(key, ANYONE, now)
        .await
        .unwrap()
        .is_none());
}

/// An operators reload that would give the identity provider the token of a tenant's operator
/// is refused, and names the operator and not the token: a token is never both.
#[tokio::test]
async fn an_operators_reload_that_takes_a_tenant_operators_token_for_the_provider_is_refused() {
    let taken = "alpha-ops-token";
    let section = super::scim_tests::section(crate::config::UnknownAccountsRule::Refuse);
    let h = start_with(taken, Some(section)).await;
    let before = digest(&h);
    let (st, v) = h.reload(&file(&h, &[(taken, None)], "")).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "operators_invalid", "{v}");
    let said = v["detail"].as_str().unwrap();
    assert!(
        said.contains("the identity provider the token of a tenant's operator")
            && said.contains("tenant `alpha` operator `ann`"),
        "{said}"
    );
    assert!(!v.to_string().contains(taken), "{v}");
    assert!(
        !v.to_string()
            .contains(&crate::operators::token_sha256_hex(taken)),
        "{v}"
    );
    assert_eq!(digest(&h), before);
    let (st, v) = h.reload(&file(&h, &[("scim-two", None)], "")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

/// The tenants of `h` as `GET /admin/tenants` holds them: whether `alpha` is loaded, and why its
/// files were refused last.
fn alpha(h: &H) -> (bool, Option<String>) {
    let others = h.state.tenants().others();
    let entry = &others.entries["alpha"];
    (entry.spec.is_some(), entry.last_error.clone())
}

/// The reason names the tenant, the operator and what holds the token, and shows neither the token
/// nor its digest.
fn names_the_provider(why: &str, op: &str, token: &str) {
    assert!(
        why.contains(&format!(
            "tenant `alpha`: [[operators]] `{op}` has the token of the identity provider"
        )),
        "{why}"
    );
    assert!(!why.contains(token), "{why}");
    let digest = crate::operators::token_sha256_hex(token);
    assert!(!why.contains(&digest), "{why}");
}

/// At a start with tenancy on, a tenant whose operator has a token of the identity provider is
/// refused and not served, and the others are.
#[tokio::test]
async fn a_tenant_operator_with_the_providers_token_is_refused_at_start() {
    let section = super::scim_tests::section(crate::config::UnknownAccountsRule::Refuse);
    let h = start_with("scim-one", Some(section)).await;
    let (loaded, why) = alpha(&h);
    assert!(!loaded);
    names_the_provider(&why.unwrap(), "ann", "scim-one");
    let r = client()
        .get(h.admin.url("/t/alpha/admin/whoami"))
        .bearer_auth("scim-one")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let others = h.state.tenants().others();
    assert!(others.entries["beta"].enabled());
    assert!(others.entries["beta"].last_error.is_none());
}

/// A tenants reload refuses a tenant whose operator has a token of the identity provider that is in
/// force, an expired one too. The tenant keeps what it had. What counts is the tokens in force, not
/// those of the start.
#[tokio::test]
async fn a_tenants_reload_refuses_a_tenant_operator_with_the_providers_token() {
    let section = super::scim_tests::section(crate::config::UnknownAccountsRule::Refuse);
    let h = start_with("alpha-ops-token", Some(section)).await;
    assert_eq!(alpha(&h), (true, None));
    let path = h
        .dir
        .path()
        .join("tenants/alpha")
        .join(crate::tenancy::spec::TENANT_FILE);
    let before = std::fs::read_to_string(&path).unwrap();
    let reload = |token: &'static str| {
        let more = format!(
            "\n[[operators]]\nname = \"thief\"\ntoken_sha256 = \"{}\"\nrole = \"viewer\"\n",
            crate::operators::token_sha256_hex(token)
        );
        std::fs::write(&path, format!("{before}{more}")).unwrap();
        let sent = client()
            .post(h.admin.url("/admin/tenants/reload"))
            .bearer_auth(ADMIN)
            .json(&json!({}))
            .send();
        async move {
            let r = sent.await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            r.json::<Value>().await.unwrap()
        }
    };
    let whoami = |token: &'static str| {
        let sent = client()
            .get(h.admin.url("/t/alpha/admin/whoami"))
            .bearer_auth(token)
            .send();
        async move { sent.await.unwrap().status() }
    };
    // Why the reload refused `alpha`; `None` when it took its files.
    let why = |v: &Value| {
        let refused = v["changes"]["refused"].as_array().unwrap();
        let of = refused.iter().find(|r| r["name"] == "alpha")?;
        assert_eq!(of["kept_previous"], true, "{v}");
        Some(of["reason"].as_str().unwrap().to_owned())
    };
    let refused = |v: &Value, token: &str| {
        names_the_provider(&why(v).unwrap(), "thief", token);
        let digest = crate::operators::token_sha256_hex(token);
        assert!(!v.to_string().contains(&digest), "{v}");
    };

    // The tenant serves before its files change on disk.
    assert_eq!(whoami("alpha-ops-token").await, StatusCode::OK);
    let v = reload("scim-one").await;
    refused(&v, "scim-one");
    let (loaded, last_error) = alpha(&h);
    assert!(loaded);
    names_the_provider(&last_error.unwrap(), "thief", "scim-one");
    // As every unknown token on a tenant's path.
    assert_eq!(whoami("scim-one").await, StatusCode::NOT_FOUND);
    assert_eq!(whoami("alpha-ops-token").await, StatusCode::OK);

    // The provider gets other tokens, one of them expired: the old one is free.
    let past = "2020-01-01T00:00:00Z";
    let (st, v) = h
        .reload(&file(
            &h,
            &[("scim-two", None), ("scim-old", Some(past))],
            "",
        ))
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    for token in ["scim-two", "scim-old"] {
        refused(&reload(token).await, token);
    }
    let v = reload("scim-one").await;
    assert_eq!(why(&v), None);
    assert_eq!(alpha(&h), (true, None));
    assert_eq!(whoami("scim-one").await, StatusCode::OK);
}

/// A tenant that a reload refuses keeps the operators it had. One of them whose token is the
/// provider's by now is nobody on every listener that has the tenant's admin routes: it gets the
/// answer of an unknown token, whether the provider's entry has expired or not,
/// and the try is counted and logged by name. The provider's own listener goes on taking the token.
#[tokio::test]
async fn the_providers_token_is_no_tenant_operators_token() {
    const TOKEN: &str = "alpha-ops-token";
    let section = super::scim_tests::section(crate::config::UnknownAccountsRule::Refuse);
    let h = start_with(TOKEN, Some(section)).await;
    // No reload brings this about on one server; a takeover does on Postgres.
    let provider_has = |entries: &[(&str, Option<i64>)]| {
        let entries: Vec<_> = entries
            .iter()
            .map(|(token, ends)| crate::config::ConsoleScimToken {
                token_sha256: crate::operators::token_sha256_hex(token),
                expires_at: ends.map(|s| h.state.now() + time::Duration::seconds(s)),
            })
            .collect();
        let tokens = crate::console_scim::ScimTokens::from_entries(&entries).unwrap();
        let scim = h.state.console_scim().unwrap();
        scim.swap(Arc::new(tokens), &crate::in_force::Changing::for_tests());
    };
    let provider = spawn_router(crate::scim::router(h.state.clone()))
        .await
        .unwrap();
    let whoami = |token: &'static str| {
        let urls = [&h.admin, &h.main, &h.console].map(|s| s.url("/t/alpha/admin/whoami"));
        async move {
            let mut out = Vec::new();
            for url in urls {
                let r = client().get(url).bearer_auth(token).send().await.unwrap();
                let mut headers = r.headers().clone();
                headers.remove("date");
                out.push((r.status(), headers, r.text().await.unwrap()));
            }
            out
        }
    };
    let failed = || {
        let text = h.state.metrics.render();
        let line = "attenuo_admin_auth_failures_total{reason=\"invalid\"} ";
        let at = text.find(line).unwrap() + line.len();
        text[at..].lines().next().unwrap().parse::<u64>().unwrap()
    };
    let is_ann = |answers: Vec<(StatusCode, reqwest::header::HeaderMap, String)>| {
        for (status, _, body) in answers {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(body.contains("\"ann\""), "{body}");
        }
    };

    is_ann(whoami(TOKEN).await);
    let unknown = whoami("nobodys-token").await;
    assert!(unknown.iter().all(|(s, _, _)| *s == StatusCode::NOT_FOUND));
    for ends in [None, Some(3_600), Some(0), Some(-3_600)] {
        provider_has(&[("scim-one", None), (TOKEN, ends)]);
        let before = failed();
        let (answers, log) = super::email_tests::logged(whoami(TOKEN)).await;
        assert_eq!(answers, unknown, "{ends:?}");
        assert_eq!(failed(), before + 3, "{ends:?}");
        let told: Vec<_> = log
            .lines()
            .filter(|l| l.contains("the token of a tenant's operator was refused"))
            .collect();
        assert_eq!(told.len(), 3, "{log}");
        for line in told {
            assert!(
                line.contains("tenant=alpha") && line.contains("operator=ann"),
                "{line}"
            );
        }
        assert!(!log.contains(TOKEN), "{log}");
        let digest = crate::operators::token_sha256_hex(TOKEN);
        assert!(!log.contains(&digest), "{log}");
    }

    // The provider ends a person's access with it.
    provider_has(&[(TOKEN, None)]);
    let body = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "externalId": "ext-alice", "userName": "alice", "active": true,
    });
    let r = client()
        .post(provider.url("/scim/v2/Users"))
        .bearer_auth(TOKEN)
        .header("content-type", "application/scim+json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let id = r.json::<Value>().await.unwrap()["id"].clone();
    let r = client()
        .delete(provider.url(&format!("/scim/v2/Users/{}", id.as_str().unwrap())))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    // Once the provider has another token, the operator is the tenant's again.
    assert_eq!(whoami(TOKEN).await, unknown);
    provider_has(&[("scim-one", None)]);
    is_ann(whoami(TOKEN).await);

    // Each such try counts against the caller's address, as with any wrong token.
    provider_has(&[(TOKEN, None)]);
    let mut tries = 0;
    while whoami(TOKEN).await[0].0 != StatusCode::TOO_MANY_REQUESTS {
        tries += 1;
        assert!(tries < 100, "the address is never held back");
    }
}

/// The browser cookie, the session cookie and the login cookie of a step-up say that an account
/// has all its roles from tenants; one with a role on the platform is not among them.
#[tokio::test]
async fn the_cookies_say_whose_roles_are_all_from_tenants() {
    let h = start(&"c".repeat(64)).await;
    let told = |claim: &'static str, value: &'static str| {
        h.idp.claims(move |c| {
            c.remove("groups");
            c.remove("team");
            c.insert(claim.into(), json!([value]));
        });
        let h = &h;
        async move {
            let s = h.start_login().await;
            let code = h.idp.authorize(&s.location);
            let r = h
                .callback(
                    &[("code", &code), ("state", &s.state)],
                    Some(&s.login_cookie),
                )
                .await;
            let set = set_cookies(r.headers());
            let browser = cookie_value(&set, super::super::BROWSER_COOKIE).unwrap();
            let (account, _) = h.oidc.sign_ins.known(&browser).unwrap();
            let session = cookie_value(&set, super::super::SESSION_COOKIE).unwrap();
            let up = h.start_step_up(&session).await;
            let (start, _) = h.oidc.sign_ins.open(&up.login_cookie).unwrap();
            let of_step_up = start.step_up.unwrap().account;
            assert_eq!(of_step_up.tag, account.tag);
            let of_session = h.oidc.sign_ins.open_session(&session).unwrap();
            assert_eq!(of_session.waits_with_tenants, account.tenants_only);
            assert_eq!(of_session.asks().of_tenants, account.tenants_only);
            (account.tenants_only, of_step_up.tenants_only)
        }
    };
    assert_eq!(told("team", "alpha-ops").await, (true, true));
    // Its role is in the default tenant, from the platform's file.
    assert_eq!(told("groups", "staff").await, (false, false));
    assert_eq!(told("groups", "platform-viewers").await, (false, false));
}
