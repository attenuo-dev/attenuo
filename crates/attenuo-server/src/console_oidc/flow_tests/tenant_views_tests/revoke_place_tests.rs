//! The places kept for a tenant's revokes ([`crate::limits::revoke_place`]) on the console with
//! sign-in: taken by a session the console's gate let in, its CSRF and step-up rules included,
//! and by no request that gate refuses.

use super::*;
use crate::tenancy::admin_scope_tests::revoke_place_tests::{is_active, lease_of, revoke_of};

const BY_SELECTOR: &str = "/admin/leases/revoke";
const BY_ID: &str = "/admin/leases/{lease_id}/revoke";

/// The parts of a session's request that the gate checks.
struct Sent<'a> {
    session: Option<&'a str>,
    csrf: Option<&'a str>,
    origin: &'a str,
}

impl Sent<'_> {
    async fn revoke(&self, h: &H, path: &str, body: &Value) -> (StatusCode, Value) {
        let mut req = client()
            .post(h.url(path))
            .header("origin", self.origin)
            .json(body);
        if let Some(session) = self.session {
            req = req.header(
                "cookie",
                format!("{}={session}", super::super::super::SESSION_COOKIE),
            );
        }
        if let Some(csrf) = self.csrf {
            req = req.header(super::super::super::CSRF_HEADER, csrf);
        }
        let r = req.send().await.unwrap();
        let status = r.status();
        (status, r.json().await.unwrap_or(Value::Null))
    }
}

/// With alpha's admin share in use a session with a role in alpha revokes by both routes, each
/// time with one of the kept places, while its other admin routes are `503 overloaded`. With
/// the kept places in use too the revokes are `503 overloaded`. A request the gate refuses gets
/// the gate's answer with every place in use, and takes none while they are free: no cookie, a
/// cookie of no session, no CSRF token, another `Origin`, a role below the route's, a tenant
/// the session does not reach, and a sign-in that is too old.
#[tokio::test]
async fn a_sessions_revoke_takes_a_kept_place_only_once_the_gate_let_it_in() {
    let h = start(&format!(
        "alpha-op-{}",
        hex::encode(super::super::super::random32())
    ))
    .await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let limits = &h.state.limits;
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let alpha = crate::tenancy::routes::resolve(&h.state, &id)
        .await
        .unwrap();
    let good = || Sent {
        session: Some(&session),
        csrf: Some(&csrf),
        origin: &h.origin,
    };

    let share = limits.take_admin_share_of("alpha");
    assert!(!share.is_empty());
    let (status, _, body) = h
        .with_session(
            reqwest::Method::GET,
            "/t/alpha/admin/whoami",
            &session,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "overloaded", "{body}");
    for route in [BY_SELECTOR, BY_ID] {
        let before = limits.given_of("alpha");
        let lease = lease_of(&h.state, &alpha);
        let (path, body) = revoke_of("alpha", route, &lease);
        let (status, body) = good().revoke(&h, &path, &body).await;
        assert_eq!(status, StatusCode::OK, "{route}: {body}");
        assert!(!is_active(&h.state, &alpha, &lease), "{route}: {body}");
        let mut want = before;
        want[0] += 1;
        assert_eq!(limits.given_of("alpha"), want, "{route}");
        assert_eq!(limits.revokes_of("alpha"), Some(0), "{route}");
    }
    let kept = limits.take_revokes_of("alpha");
    let lease = lease_of(&h.state, &alpha);
    for route in [BY_SELECTOR, BY_ID] {
        let (path, body) = revoke_of("alpha", route, &lease);
        let (status, body) = good().revoke(&h, &path, &body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route}: {body}");
        assert_eq!(body["code"], "overloaded", "{route}: {body}");
    }
    drop((share, kept));

    let unknown = hex::encode(super::super::super::random32());
    for full in [false, true] {
        let held = full.then(|| {
            (
                limits.take_admin_share_of("alpha"),
                limits.take_revokes_of("alpha"),
            )
        });
        let before = limits.given_of("alpha");
        for route in [BY_SELECTOR, BY_ID] {
            let refused: [(Sent<'_>, &str, StatusCode, &str); 6] = [
                (
                    Sent {
                        session: None,
                        ..good()
                    },
                    "alpha",
                    StatusCode::UNAUTHORIZED,
                    "missing_token",
                ),
                (
                    Sent {
                        session: Some(&unknown),
                        ..good()
                    },
                    "alpha",
                    StatusCode::NOT_FOUND,
                    "tenant_unknown",
                ),
                (
                    Sent {
                        csrf: None,
                        ..good()
                    },
                    "alpha",
                    StatusCode::FORBIDDEN,
                    "console_csrf_mismatch",
                ),
                (
                    Sent {
                        origin: "https://elsewhere.example",
                        ..good()
                    },
                    "alpha",
                    StatusCode::FORBIDDEN,
                    "console_origin_mismatch",
                ),
                (
                    good(),
                    "beta",
                    StatusCode::FORBIDDEN,
                    "admin_role_insufficient",
                ),
                (good(), "gamma", StatusCode::NOT_FOUND, "tenant_unknown"),
            ];
            for (sent, tenant, status, code) in refused {
                let (path, body) = revoke_of(tenant, route, &lease);
                let (got, body) = sent.revoke(&h, &path, &body).await;
                let what = format!("{path} {code} full={full}: {body}");
                assert_eq!(got, status, "{what}");
                assert_eq!(body["code"], code, "{what}");
            }
        }
        assert_eq!(limits.given_of("alpha"), before, "full={full}");
        assert_eq!(limits.given_of("beta")[..2], [0; 2], "full={full}");
        drop(held);
    }
    assert!(is_active(&h.state, &alpha, &lease));

    // The sign-in is too old for the revoke by selector.
    h.clock.advance(Duration::from_secs(301));
    for full in [false, true] {
        let held = full.then(|| {
            (
                limits.take_admin_share_of("alpha"),
                limits.take_revokes_of("alpha"),
            )
        });
        let before = limits.given_of("alpha");
        let (path, body) = revoke_of("alpha", BY_SELECTOR, &lease);
        let (status, body) = good().revoke(&h, &path, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "full={full}: {body}");
        assert_eq!(body["code"], "step_up_required", "full={full}: {body}");
        assert_eq!(limits.given_of("alpha"), before, "full={full}");
        drop(held);
    }
}
