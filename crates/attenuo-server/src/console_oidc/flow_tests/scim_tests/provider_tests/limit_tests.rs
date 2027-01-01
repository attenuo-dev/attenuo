//! The limits of the listener, what it says about itself, the parts of an answer, and the listener
//! as `crate::run` serves it.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

/// A server whose section is changed by `f`.
pub(super) async fn start_with(f: impl FnOnce(&mut Config)) -> (H, Provider) {
    let h = start(UnknownAccountsRule::Refuse).await;
    let h = restart(h, f).await;
    let p = Provider::of(&h).await;
    (h, p)
}

/// A full table refuses a new person and says which setting it is. It still lets a deleted one be
/// created again, blocks and deletes, and a higher number opens it.
#[tokio::test]
async fn a_full_table_opens_with_a_higher_number() {
    let (h, p) = start_with(|c| c.admin_ui.scim.as_mut().unwrap().max_accounts = 2).await;
    let a = p.made("a").await;
    let b = p.made("b").await;
    let full = |a: &Answer| {
        assert_eq!(a.refusal(), (507, None), "{a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.contains("[admin_ui.scim] max_accounts"), "{detail}");
    };
    full(&p.post(&user("c", "c")).await);
    assert_eq!(p.set(&a, false).await.status, 200);
    assert_eq!(p.delete(&b).await.status, 204);
    // A deleted row stays, so there is still no place.
    full(&p.post(&user("c", "c")).await);
    full(&p.post(&with(user("c", "c"), "active", json!(false))).await);
    let records = records_by(
        &h,
        &crate::scim::accounts::records_digest(&h.idp.issuer, "c"),
    )
    .await;
    assert_eq!(records, told(&[]));
    assert_eq!(p.post(&user("b", "b")).await.status, 201);
    let samples = |h: &H| {
        ["active", "inactive", "deleted"]
            .map(|s| sample(h, &format!("attenuo_scim_accounts{{state=\"{s}\"}}")))
    };
    assert_eq!(samples(&h).map(|n| n.to_string()), ["1", "1", "0"]);
    drop(p);
    let h = restart(h, |c| c.admin_ui.scim.as_mut().unwrap().max_accounts = 3).await;
    let p = Provider::of(&h).await;
    assert_eq!(p.post(&user("c", "c")).await.status, 201);
    full(&p.post(&user("d", "d")).await);
}

/// Lookups and creates at their limit hold no deactivate and no delete up.
#[tokio::test]
async fn deactivates_get_through_while_lookups_are_at_their_limit() {
    let (h, p) = start_with(|c| c.admin_ui.scim.as_mut().unwrap().requests_per_minute = 6).await;
    let mut ids = Vec::new();
    for person in [ALICE, "b", "c", "d"] {
        ids.push(p.made(person).await);
    }
    let session = h.sign_in().await;
    assert_eq!(p.get(USERS).await.status, 200);
    assert_eq!(p.get("/scim/v2/Schemas").await.status, 200);
    let whole = user("b", &name_of("b"));
    for refused in [
        p.get(USERS).await,
        p.get("/scim/v2/ServiceProviderConfig").await,
        p.get("/scim/v2/nothing").await,
        p.post(&user("new", "new")).await,
        p.set(&ids[1], true).await,
        p.put(&ids[1], &whole).await,
        p.text("PATCH", &format!("{USERS}/{}", ids[1]), "{").await,
    ] {
        assert_eq!(refused.status, 429, "{refused:?}");
        let wait: u64 = refused.headers["retry-after"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&wait), "{wait}");
    }
    // Each way to say it: a PATCH, a PUT, a create, a call that is refused, a delete.
    assert_eq!(p.set(&ids[0], false).await.status, 200);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    let off = |person: &str| with(user(person, &name_of(person)), "active", json!("False"));
    assert_eq!(p.put(&ids[1], &off("b")).await.status, 200);
    assert_eq!(p.post(&off("c")).await.status, 409);
    assert_eq!(state_of(&h, "c").await, is("active", true));
    let bad = json!([{"op": "replace", "path": "active", "value": false}, {"op": "remove"}]);
    assert_eq!(p.patch(&ids[3], bad).await.status, 400);
    assert_eq!(state_of(&h, "d").await, is("active", true));
    assert_eq!(p.delete(&ids[3]).await.status, 204);
    // Their own count has an end too.
    assert_eq!(p.delete(&ids[3]).await.status, 404);
    assert_eq!(p.delete(&ids[2]).await.status, 429);
    for (limit, n) in [("other_calls", 7.0), ("takes_access_away", 1.0)] {
        let name = format!("attenuo_scim_requests_rate_limited_total{{limit=\"{limit}\"}}");
        assert!((sample(&h, &name) - n).abs() < 0.5, "{limit}");
    }
}

/// Wrong tokens are counted and bounded, write no record, and are refused before the body is
/// read. They never hold the right one up, also from the same address: a call that waits keeps the
/// access of a person who left.
#[tokio::test]
async fn a_wrong_token_is_refused_before_the_body_and_bounded() {
    let (h, p) = start_with(|c| c.limits.admin_failed_auth_per_minute = 4).await;
    let id = p.made(ALICE).await;
    let records = log_length(&h).await;
    let head = |token: &str, length: usize| {
        format!(
            "PATCH {USERS}/{id} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
             content-type: application/scim+json\r\ncontent-length: {length}\r\n\r\n"
        )
    };
    // The answer to a request whose body does not come.
    let addr = p.listener.addr;
    let answer = |head: String| async move {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(head.as_bytes()).await.unwrap();
        let mut seen = vec![0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(1), c.read(&mut seen)).await;
        n.map(|n| String::from_utf8_lossy(&seen[..n.unwrap()]).into_owned())
    };
    let refused = answer(head("scim-two", 5000))
        .await
        .expect("an answer without the body");
    assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
    // The right token is let through to the body, which the server waits for.
    assert!(answer(head(TOKEN, 5000)).await.is_err());

    let off = json!({"schemas": [PATCH_URN], "Operations": [
        {"op": "replace", "path": "active", "value": false}]});
    let call = |token: &'static str| {
        let bearer = format!("Bearer {token}");
        let body = off.to_string().into_bytes();
        let at = format!("{USERS}/{id}");
        let p = &p;
        async move {
            let headers = [
                ("authorization", bearer.as_str()),
                ("content-type", "application/json"),
            ];
            p.send("PATCH", &at, &headers, body).await
        }
    };
    for _ in 0..3 {
        assert_eq!(call("scim-two").await.status, 401);
    }
    // Past the limit the answer is another one, before the body too.
    let a = call("scim-two").await;
    assert_eq!(a.status, 429, "{a:?}");
    assert!(a.headers.contains_key("retry-after"));
    let refused = answer(head("scim-two", 5000)).await.expect("an answer");
    assert!(refused.starts_with("HTTP/1.1 429 "), "{refused}");
    // A call without a token is no guess.
    assert_eq!(p.send("GET", USERS, &[], vec![]).await.status, 401);
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
    assert_eq!(log_length(&h).await, records);
    // The right one is served, and wrong ones that follow it change nothing.
    assert_eq!(call(TOKEN).await.status, 200);
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));
    assert_eq!(call("scim-two").await.status, 429);
    assert_eq!(p.get(USERS).await.status, 200);
    for (name, n) in [
        ("auth_failures_total{reason=\"invalid\"}", 7.0),
        ("auth_failures_total{reason=\"missing\"}", 1.0),
        ("requests_rate_limited_total{limit=\"wrong_tokens\"}", 3.0),
    ] {
        let name = format!("attenuo_scim_{name}");
        assert!((sample(&h, &name) - n).abs() < 0.5, "{name}");
    }
}

/// An expired token is refused as an unknown one, with the same answer.
#[tokio::test]
async fn an_expired_token_is_refused_as_an_unknown_one() {
    let (h, p) = start_with(|_| {}).await;
    let expires = h.state.now() + time::Duration::hours(1);
    let h = {
        drop(p);
        restart(h, |c| {
            c.admin_ui.scim.as_mut().unwrap().tokens[0].expires_at = Some(expires);
        })
        .await
    };
    let p = Provider::of(&h).await;
    assert_eq!(p.get(USERS).await.status, 200);
    h.clock.advance(Duration::from_secs(3601));
    let expired = p.get(USERS).await;
    let unknown = p
        .send(
            "GET",
            USERS,
            &[("authorization", "Bearer scim-two")],
            vec![],
        )
        .await;
    assert_eq!((expired.status, &expired.body), (401, &unknown.body));
    let count = |r: &str| {
        sample(
            &h,
            &format!("attenuo_scim_auth_failures_total{{reason=\"{r}\"}}"),
        )
    };
    assert_eq!(
        (count("expired").to_string(), count("invalid").to_string()),
        ("1".into(), "1".into())
    );
}

/// A body that is too large, or of another type, is refused and changes nothing.
#[tokio::test]
async fn a_body_has_a_type_and_a_size() {
    let (h, p) = start_with(|_| {}).await;
    let id = p.made(ALICE).await;
    let at = format!("{USERS}/{id}");
    let off = with(user(ALICE, &name_of(ALICE)), "active", json!(false));
    let bearer = format!("Bearer {TOKEN}");
    for kind in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
    ] {
        let mut headers = vec![("authorization", bearer.as_str())];
        headers.extend(kind.map(|k| ("content-type", k)));
        let a = p
            .send("PUT", &at, &headers, off.to_string().into_bytes())
            .await;
        assert_eq!(a.status, 415, "{kind:?}");
    }
    let limit = crate::scim::BODY_LIMIT;
    let filled = |size: usize| {
        let without = with(off.clone(), "title", json!("")).to_string().len();
        with(off.clone(), "title", json!("x".repeat(size - without))).to_string()
    };
    assert_eq!(p.text("PUT", &at, &filled(limit + 1)).await.status, 413);
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
    assert_eq!(p.text("PUT", &at, &filled(limit)).await.status, 200);
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));
    // Deep nesting is skipped where nothing is kept, and refused where a name is looked for. It is
    // never followed far enough to use up the stack.
    let deep = |name: &str, n: usize| {
        let deep = format!("{}{}", "[".repeat(n), "]".repeat(n));
        let whole = with(user(ALICE, &name_of(ALICE)), "active", json!(true)).to_string();
        format!("{},\"{name}\":{deep}}}", &whole[..whole.len() - 1])
    };
    assert_eq!(p.text("PUT", &at, &deep("a", 30_000)).await.status, 200);
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
    for name in ["userName", "active", "schemas", USER_URN] {
        let a = p.text("PUT", &at, &deep(name, 30_000)).await;
        assert_eq!(a.status, 400, "{name}: {a:?}");
    }
    let open = "[".repeat(limit);
    for method in ["PUT", "PATCH"] {
        assert_eq!(p.text(method, &at, &open).await.status, 400, "{method}");
    }
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
}

/// What attenuo does not keep never makes it lose an `active: false`, whatever it holds: a number
/// that is too large, half of a surrogate pair (a name that was cut inside an emoji), deep nesting,
/// a byte order mark in front.
#[tokio::test]
async fn a_value_that_is_not_kept_never_loses_a_block() {
    let (h, p) = start_with(|_| {}).await;
    let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
    for (n, value) in ["1e999", r#""a \ud83d""#, &deep].into_iter().enumerate() {
        for bom in ["", "\u{feff}"] {
            let person = format!("p{n}{}", bom.len());
            let id = p.made(&person).await;
            let at = format!("{USERS}/{id}");
            let whole = user(&person, &name_of(&person)).to_string();
            let whole = &whole[..whole.len() - 1];
            let on = with(user(&person, &name_of(&person)), "active", json!(true)).to_string();
            let put = format!("{bom}{whole},\"displayName\":{value},\"active\":false}}");
            let patch = format!(
                "{bom}{{\"schemas\":[\"{PATCH_URN}\"],\"Operations\":[{{\"op\":\"replace\",\
                 \"path\":\"displayName\",\"value\":{value}}},{{\"op\":\"replace\",\"value\":\
                 {{\"title\":{value},\"active\":false}}}}]}}"
            );
            for (method, body) in [("PUT", put), ("PATCH", patch)] {
                assert_eq!(p.text("PUT", &at, &on).await.status, 200);
                assert_eq!(state_of(&h, &person).await, is("active", false));
                let a = p.text(method, &at, &body).await;
                assert_eq!(a.status, 200, "{method} {n}: {a:?}");
                let now = state_of(&h, &person).await;
                assert_eq!(now, is("inactive", false), "{method} {n}");
            }
        }
    }
}

/// The places of the listener: 64 requests at once, and at most 48 that only read. A call whose
/// body does not come holds its place until the body timeout ends it.
#[tokio::test]
async fn the_listener_has_a_number_of_places_and_a_body_has_a_time() {
    use crate::scim::limits::{IN_FLIGHT, READS_IN_FLIGHT};
    let (h, p) = start_with(|c| c.limits.request_body_timeout_seconds = 2).await;
    let id = p.made(ALICE).await;
    let addr = p.listener.addr;
    let begin = |method: &str, token: &str| {
        format!(
            "{method} {USERS}/{id} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
             content-type: application/scim+json\r\ncontent-length: 500\r\n\r\n"
        )
    };
    let open = |head: String| async move {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(head.as_bytes()).await.unwrap();
        c
    };
    // A wrong token takes no place for longer than its answer.
    let mut wrong = Vec::new();
    for _ in 0..10 {
        wrong.push(open(begin("PUT", "scim-two")).await);
    }
    let mut held = Vec::new();
    for n in 0..IN_FLIGHT {
        let method = ["POST", "PUT", "PATCH"][n % 3];
        let head = begin(method, TOKEN);
        held.push(
            open(if method == "POST" {
                head.replace(&format!("/{id}"), "")
            } else {
                head
            })
            .await,
        );
    }
    let shed = "attenuo_requests_shed_total";
    let before = sample(&h, shed);
    let limits = h.state.scim_limits.as_ref().unwrap();
    let full = std::time::Instant::now();
    while limits.places_left() != (0, READS_IN_FLIGHT) {
        assert!(
            full.elapsed() < Duration::from_secs(2),
            "the places are taken"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for a in [p.set(&id, false).await, p.get(USERS).await] {
        assert_eq!(a.status, 503, "{a:?}");
        assert_eq!(a.headers["retry-after"], "1");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.starts_with("overloaded: "), "{detail}");
    }
    assert!((sample(&h, shed) - before - 2.0).abs() < 0.5);
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
    // The bodies never come: each call ends with a 408, and its place is free again.
    for mut c in held {
        let mut seen = vec![0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(20), c.read(&mut seen))
            .await
            .expect("an answer")
            .unwrap();
        let seen = String::from_utf8_lossy(&seen[..n]).into_owned();
        assert!(seen.starts_with("HTTP/1.1 408 "), "{seen}");
        assert!(seen.contains("application/scim+json"), "{seen}");
    }
    drop(wrong);
    assert_eq!(p.set(&id, false).await.status, 200);
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));
}

/// With `[server.forwarded_client_cert]` a request that names a client certificate in a header is
/// refused: only the listener for the proxy reads one. With `[admin_ui.scim.tls]` so is a request
/// that did not come over TLS.
#[tokio::test]
async fn a_request_comes_over_tls_and_names_no_client_certificate() {
    let (h, p) = start_with(|c| {
        c.server.public_url = Some("https://attenuo.example".to_owned());
        c.admin.serve_on_main_listener = true;
        c.dev.allow_root_mint_off_loopback = true;
        c.server.forwarded_client_cert = Some(crate::config::ForwardedClientCertSection {
            listen: "127.0.0.1:9199".parse().unwrap(),
            trusted_peers: vec!["127.0.0.1".to_owned()],
        });
    })
    .await;
    let id = p.made(ALICE).await;
    let at = format!("{USERS}/{id}");
    let bearer = format!("Bearer {TOKEN}");
    let headers = [
        ("authorization", bearer.as_str()),
        ("client-cert", ":AAAA:"),
    ];
    for (method, path) in [("GET", USERS), ("DELETE", at.as_str())] {
        let a = p.send(method, path, &headers, vec![]).await;
        assert_eq!(a.status, 400, "{method}: {a:?}");
    }
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
    drop(p);

    // The router alone, served as no server does it: without the TLS that the config names.
    let mut s = stop(h).await;
    let (cert, key) = (s.dir.path().join("scim.crt"), s.dir.path().join("scim.key"));
    write_certificate(&cert, &key);
    s.cfg.admin_ui.scim.as_mut().unwrap().tls = Some(crate::config::ServerTlsSection {
        cert_pem_path: cert,
        key_pem_path: key,
        client_certificates: crate::config::ClientCertificates::Off,
        key_exchange: crate::config::KeyExchange::default(),
    });
    let h = s.serve().await;
    let p = Provider::of(&h).await;
    assert_eq!(p.get(USERS).await.status, 500);
    assert_eq!(p.delete(&id).await.status, 500);
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
}

/// No line of the log, at any level that a server is run with, holds a name, an id of the provider,
/// a token or a query.
#[tokio::test]
async fn no_log_line_holds_a_name_a_token_or_a_query() {
    let (_h, p) = start_with(|_| {}).await;
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let id = p.post(&user("marker-external", "marker-name")).await.id();
    let bad = with(
        user("marker-other", "marker-second"),
        "active",
        json!(false),
    );
    assert_eq!(p.put(&id, &bad).await.status, 400);
    let found = p
        .list(&[
            ("filter", "userName eq \"marker-name\""),
            ("x", "marker-query"),
        ])
        .await;
    assert_eq!(found.body["totalResults"], 1);
    let a = p.list(&[("filter", "marker-filter eq \"x\"")]).await;
    assert_eq!(a.status, 400);
    let wrong = [("authorization", "Bearer marker-token")];
    assert_eq!(p.send("GET", USERS, &wrong, vec![]).await.status, 401);
    // Bodies that are not read, and a call that another one overtakes.
    let whole = format!("{USERS}/{id}");
    let half = r#"{"userName": "marker-half \ud83d", "active": false}"#;
    assert_eq!(p.text("PUT", &whole, half).await.status, 400);
    assert_eq!(p.text("PUT", &whole, "{\"marker-cut").await.status, 400);
    assert_eq!(p.delete(&id).await.status, 204);
    let lines = log();
    // The calls did log.
    for part in ["DEBUG", "without a live token", "changed a console account"] {
        assert!(lines.contains(part), "{part}: {lines}");
    }
    let bad: Vec<&str> = lines
        .lines()
        .filter(|l| l.contains("marker") || l.contains(TOKEN))
        .collect();
    assert_eq!(bad, Vec::<&str>::new());
}

/// The descriptions, and the parts of SCIM that are not served.
#[tokio::test]
async fn the_listener_says_what_it_serves() {
    let (_h, p) = start_with(|_| {}).await;
    let config = p.get("/scim/v2/ServiceProviderConfig").await;
    assert_eq!(config.status, 200);
    assert_eq!(config.body["patch"]["supported"], true);
    assert_eq!(config.body["bulk"]["supported"], false);
    assert_eq!(
        config.body["filter"],
        json!({"supported": true, "maxResults": 200})
    );
    let types = ["User", "Group"].map(|t| format!("/scim/v2/ResourceTypes/{t}"));
    let schemas = [USER_URN, GROUP_URN].map(|urn| format!("/scim/v2/Schemas/{urn}"));
    for (list, each) in [
        ("/scim/v2/ResourceTypes", &types),
        ("/scim/v2/Schemas", &schemas),
    ] {
        // Paging, sorting and `attributes` are ignored.
        for query in [
            "",
            "?startIndex=5&count=0&sortBy=x&attributes=id&attributes=x",
        ] {
            let all = p.get(&format!("{list}{query}")).await;
            assert_eq!(all.body["schemas"], json!([LIST_URN]));
            assert_eq!(all.body["totalResults"], 2);
            assert_eq!(all.body["Resources"].as_array().unwrap().len(), 2);
            for (n, one) in each.iter().enumerate() {
                let shown = p.get(&format!("{one}{query}")).await;
                assert_eq!(all.body["Resources"][n], shown.body);
                assert_eq!(shown.body["meta"]["location"], one.as_str());
            }
        }
        assert_eq!(p.get(&format!("{list}/nothing")).await.status, 404);
        for path in [list, each[0].as_str(), each[1].as_str()] {
            assert_eq!(
                p.get(&format!("{path}?filter=x")).await.refusal(),
                (403, None)
            );
            assert_eq!(p.text("POST", path, "{}").await.status, 405);
        }
    }
    let filter = "/scim/v2/ServiceProviderConfig?filter=";
    assert_eq!(p.get(filter).await.status, 403);
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        let a = p.text(method, "/scim/v2/Me", "").await;
        assert_eq!(a.refusal(), (501, None), "{method}");
    }
    let a = p.text("POST", "/scim/v2/Bulk", "{}").await;
    assert_eq!(a.refusal(), (501, None));
}

/// `attributes` and `excludedAttributes` at every call that answers with a user.
#[tokio::test]
async fn every_answer_with_a_user_holds_the_parts_that_were_asked_for() {
    let (h, p) = start_with(|_| {}).await;
    let whole = user(ALICE, "alice");
    let mut id = String::new();
    let some = "attributes=userName,meta.location,nickName";
    let not = "excludedAttributes=userName,meta.location,nickName,id,schemas";
    for (query, members, meta) in [
        (
            "",
            vec!["active", "externalId", "id", "meta", "schemas", "userName"],
            4,
        ),
        (some, vec!["id", "meta", "schemas", "userName"], 1),
        (
            not,
            vec!["active", "externalId", "id", "meta", "schemas"],
            3,
        ),
    ] {
        if !id.is_empty() {
            assert_eq!(p.delete(&id).await.status, 204);
        }
        let made = p
            .text("POST", &format!("{USERS}?{query}"), &whole.to_string())
            .await;
        id = made.id();
        // The header is there whatever the body holds.
        assert_eq!(made.headers["location"], format!("{USERS}/{id}").as_str());
        let at = format!("{USERS}/{id}?{query}");
        let on = json!({"schemas": [PATCH_URN], "Operations": [
            {"op": "replace", "path": "active", "value": true}]});
        let list = p.get(&format!("{USERS}?{query}")).await.body["Resources"][0].clone();
        let filter = format!("{USERS}?{query}&filter=externalId%20eq%20%22{ALICE}%22");
        let found = p.get(&filter).await.body["Resources"][0].clone();
        for body in [
            made.body.clone(),
            p.get(&at).await.body,
            p.text("PUT", &at, &whole.to_string()).await.body,
            p.text("PATCH", &at, &on.to_string()).await.body,
            list,
            found,
        ] {
            let mut has: Vec<&String> = body.as_object().unwrap().keys().collect();
            has.sort();
            assert_eq!(has, members, "{query}");
            assert_eq!(body["meta"].as_object().unwrap().len(), meta, "{query}");
        }
    }
    // Both: refused, and an `active: false` in the body counts.
    let both = format!("{USERS}/{id}?attributes=id&excludedAttributes=id");
    assert_eq!(p.get(&both).await.refusal(), (400, Some("invalidValue")));
    let off = with(whole.clone(), "active", json!(false));
    assert_eq!(
        p.text("PUT", &both, &off.to_string()).await.refusal(),
        (400, Some("invalidValue"))
    );
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));
}

/// The calls of two providers, in the shapes that ADR-0045 notes from their pages. Neither the pages
/// nor a running tenant were checked for this test.
#[tokio::test]
async fn the_calls_of_two_providers_in_their_own_shapes() {
    let (h, p) = start_with(|_| {}).await;
    // Okta: a page of two, a lookup without a match, a create, the whole user again, and an
    // operation without a path.
    let page = p.get(&format!("{USERS}?startIndex=1&count=2")).await;
    assert_eq!((page.status, &page.body["Resources"]), (200, &json!([])));
    let lookup = format!(
        "{USERS}?filter=userName%20eq%20%22test.user%40example.com%22&startIndex=1&count=100"
    );
    let none = p.get(&lookup).await;
    assert_eq!((none.status, &none.body["totalResults"]), (200, &json!(0)));
    let mut okta = json!({
        "schemas": [USER_URN],
        "userName": "test.user@example.com",
        "name": {"givenName": "Test", "familyName": "User"},
        "emails": [{"primary": true, "value": "test.user@example.com", "type": "work"}],
        "displayName": "Test User",
        "locale": "en-US",
        "externalId": "00ujl29u0le5T6Aj10h7",
        "groups": [],
        "password": format!("pw{}", super::super::now(&h)),
        "active": true,
    });
    let id = p.post(&okta).await.id();
    assert_eq!(p.get(&lookup).await.body["Resources"][0]["id"], id.as_str());
    okta["id"] = json!(id);
    okta["meta"] = json!({"resourceType": "User"});
    okta["active"] = json!(false);
    let a = p.put(&id, &okta).await;
    assert_eq!((a.status, &a.body["active"]), (200, &json!(false)));
    for active in [true, false] {
        let a = p
            .patch(&id, json!([{"op": "replace", "value": {"active": active}}]))
            .await;
        assert_eq!((a.status, &a.body["active"]), (200, &json!(active)));
    }

    // Entra ID: a lookup of a random user, a create with an extension and empty roles, a second
    // create, and words in the place of booleans.
    let random = uuid::Uuid::new_v4();
    let a = p
        .get(&format!("{USERS}?filter=userName+eq+%22{random}%22"))
        .await;
    assert_eq!(
        (a.status, &a.body["totalResults"], &a.body["Resources"]),
        (200, &json!(0), &json!([]))
    );
    let entra = json!({
        "schemas": [
            USER_URN,
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
        ],
        "externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
        "userName": "Test_User_ab6490ee",
        "active": true,
        "emails": [{"primary": true, "type": "work", "value": "t@example.com"}],
        "meta": {"resourceType": "User"},
        "name": {"formatted": "given family"},
        "roles": [],
    });
    let id = p.post(&entra).await.id();
    assert_eq!(p.post(&entra).await.refusal(), (409, Some("uniqueness")));
    let words = json!([
        {"op": "Replace", "path": "displayName", "value": "New Name"},
        {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "n@example.com"},
        {"op": "Add", "path": "name.familyName", "value": "Name"},
        {"op": "Replace", "path": "active", "value": "False"},
    ]);
    let a = p.patch(&id, words).await;
    assert_eq!((a.status, &a.body["active"]), (200, &json!(false)), "{a:?}");
    assert_eq!(p.delete(&id).await.status, 204);
}

/// Write a new certificate for `localhost` and its key; the certificate.
fn write_certificate(cert: &std::path::Path, key: &std::path::Path) -> String {
    let pair = rcgen::KeyPair::generate().unwrap();
    let made = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    std::fs::write(cert, made.pem()).unwrap();
    std::fs::write(key, pair.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    made.pem()
}

/// The listener as a server runs it: bound with the others, over TLS with `[admin_ui.scim.tls]`,
/// its certificate reloaded with theirs, and stopped with them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_runs_the_listener_beside_the_others() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let mut s = stop(h).await;
    let (cert, key) = (s.dir.path().join("scim.crt"), s.dir.path().join("scim.key"));
    let write = || {
        let pem = write_certificate(&cert, &key);
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
            .build()
            .unwrap()
    };
    let first = write();
    let on = crate::shutdown_tests::free_port();
    s.cfg.admin_ui.listen = "127.0.0.1:0".parse().unwrap();
    {
        let scim = s.cfg.admin_ui.scim.as_mut().unwrap();
        scim.listen = on;
        scim.tls = Some(crate::config::ServerTlsSection {
            cert_pem_path: cert.clone(),
            key_pem_path: key.clone(),
            client_certificates: crate::config::ClientCertificates::Off,
            key_exchange: crate::config::KeyExchange::default(),
        });
    }
    let state = Arc::new(AppState::from_config_with_clock(&s.cfg, s.clock.clone()).unwrap());
    let app = crate::router(state.clone(), Vec::new(), &s.cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let main = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn({
        let (cfg, state) = (s.cfg.clone(), state.clone());
        async move {
            crate::run(&cfg, state, app, listener, async move {
                let _ = stopped.await;
            })
            .await
        }
    });
    let url = format!(
        "https://localhost:{}/scim/v2/ServiceProviderConfig",
        on.port()
    );
    let get = |c: &reqwest::Client| c.get(&url).bearer_auth(TOKEN).send();
    let end = std::time::Instant::now() + Duration::from_secs(20);
    let answer = loop {
        match get(&first).await {
            Ok(r) => break r,
            Err(e) => assert!(std::time::Instant::now() < end, "{e:?}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(answer.status(), StatusCode::OK);
    let r = first
        .get(format!("https://localhost:{}/admin/whoami", on.port()))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // Without TLS there is no answer.
    let plain = format!("http://localhost:{}/scim/v2/Schemas", on.port());
    assert!(client().get(plain).bearer_auth(TOKEN).send().await.is_err());

    // New files, a reload, and new connections see the new certificate.
    let second = write();
    assert!(get(&second).await.is_err());
    let r = client()
        .post(format!("http://{main}/admin/tls/reload"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    let (status, body) = (r.status(), r.json::<Value>().await.unwrap());
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["admin_ui_scim"]["changed"], true, "{body}");
    assert_eq!(get(&second).await.unwrap().status(), StatusCode::OK);

    let released = state.released();
    stop.send(()).unwrap();
    running.await.unwrap().unwrap();
    assert!(get(&second).await.is_err());
    drop(state);
    tokio::time::timeout(Duration::from_secs(10), released)
        .await
        .expect("the server let go of its store");
}

/// The files of `[admin_ui.scim.tls]` are read at the start: one that cannot be used refuses it.
#[tokio::test]
async fn a_certificate_that_cannot_be_read_refuses_the_start() {
    let h = start(UnknownAccountsRule::Refuse).await;
    let mut s = stop(h).await;
    let missing = s.dir.path().join("missing.pem");
    s.cfg.admin_ui.scim.as_mut().unwrap().tls = Some(crate::config::ServerTlsSection {
        cert_pem_path: missing.clone(),
        key_pem_path: missing,
        client_certificates: crate::config::ClientCertificates::Off,
        key_exchange: crate::config::KeyExchange::default(),
    });
    let e = AppState::from_config_with_clock(&s.cfg, s.clock.clone())
        .err()
        .expect("a refusal");
    assert!(format!("{e:#}").contains("[admin_ui.scim.tls]"), "{e:#}");
}
