//! The calls of the identity provider (`crate::scim`, ADR-0045 section 7), over HTTP on its own
//! listener, beside the console's sign-in with the test provider of the parent module.
//!
//! A scenario that depends on the store is a function over a running server. The tests here run
//! each one on SQLite; `cluster_tests` runs them on a node of a cluster on Postgres. What a
//! scenario looks at, it reads over HTTP: the accounts and the records from the admin API.

use super::*;

pub(super) mod access_tests;
pub(super) mod fault_tests;
mod group_fault_tests;
pub(super) mod group_life_tests;
mod group_limit_tests;
pub(super) mod group_tests;
mod limit_tests;
pub(super) mod scenarios_tests;
pub(super) mod store_place_tests;

pub(super) const USERS: &str = "/scim/v2/Users";
pub(super) const GROUPS: &str = "/scim/v2/Groups";
const USER_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_URN: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH_URN: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const LIST_URN: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_URN: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const TOKEN: &str = "scim-one";
pub(super) const CREATE: &str = "admin.console.accounts.create";
pub(super) const ACTIVATE: &str = "admin.console.accounts.activate";
pub(super) const DEACTIVATE: &str = "admin.console.accounts.deactivate";
pub(super) const DELETE: &str = "admin.console.accounts.delete";
/// The reason of the record of an operator's or the provider's own change.
pub(super) const DONE: &str = "admin_action";
/// The reason of the record of a refused call that ended access.
pub(super) const BY_REFUSED: &str = attenuo_audit::ACCOUNT_REFUSED_CALL;

/// The provider: a client of the listener of `[admin_ui.scim]`.
pub(super) struct Provider {
    listener: Spawned,
}

/// An answer of the listener.
#[derive(Debug)]
pub(super) struct Answer {
    pub(super) status: u16,
    pub(super) headers: reqwest::header::HeaderMap,
    pub(super) body: Value,
}

impl Answer {
    /// The status and the `scimType` of a refusal.
    pub(super) fn refusal(&self) -> (u16, Option<&str>) {
        (self.status, self.body["scimType"].as_str())
    }

    pub(super) fn id(&self) -> String {
        assert!(self.status < 300, "{self:?}");
        self.body["id"].as_str().expect("an id").to_owned()
    }
}

impl Provider {
    /// The listener of the server `h`.
    pub(super) async fn of(h: &H) -> Self {
        Self::on(&h.state).await
    }

    pub(super) async fn on(state: &Arc<AppState>) -> Self {
        Self {
            listener: spawn_router(crate::scim::router(state.clone()))
                .await
                .unwrap(),
        }
    }

    /// Any request. What holds for every answer is checked here.
    pub(super) async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Answer {
        let method: reqwest::Method = method.parse().unwrap();
        let mut req = client()
            .request(method.clone(), self.listener.url(path))
            .body(body);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let r = req.send().await.unwrap();
        let (status, headers) = (r.status().as_u16(), r.headers().clone());
        let text = r.text().await.unwrap();
        assert_eq!(headers["cache-control"], "no-store", "{method} {path}");
        for name in [
            "etag",
            "server",
            "set-cookie",
            "access-control-allow-origin",
        ] {
            assert!(!headers.contains_key(name), "{method} {path}: {name}");
        }
        let body = if status == 204 || method == reqwest::Method::HEAD {
            assert_eq!(text, "", "{method} {path}");
            Value::Null
        } else {
            assert_eq!(
                headers["content-type"], "application/scim+json",
                "{method} {path}"
            );
            serde_json::from_str(&text).unwrap()
        };
        if status >= 400 && method != reqwest::Method::HEAD {
            assert_eq!(body["schemas"], json!([ERROR_URN]), "{body}");
            assert_eq!(body["status"], status.to_string(), "{body}");
            assert!(body["detail"].is_string(), "{body}");
        }
        Answer {
            status,
            headers,
            body,
        }
    }

    /// A request with the provider's token and `body` as text.
    pub(super) async fn text(&self, method: &str, path: &str, body: &str) -> Answer {
        let bearer = format!("Bearer {TOKEN}");
        let mut headers = vec![("authorization", bearer.as_str())];
        if !body.is_empty() {
            headers.push(("content-type", "application/scim+json"));
        }
        self.send(method, path, &headers, body.as_bytes().to_vec())
            .await
    }

    pub(super) async fn get(&self, path: &str) -> Answer {
        self.text("GET", path, "").await
    }

    /// `GET /Users` with these query parameters.
    async fn list(&self, query: &[(&str, &str)]) -> Answer {
        let mut url = reqwest::Url::parse("http://localhost").unwrap();
        url.query_pairs_mut().extend_pairs(query);
        self.get(&format!("{USERS}?{}", url.query().unwrap())).await
    }

    pub(super) async fn post(&self, body: &Value) -> Answer {
        self.text("POST", USERS, &body.to_string()).await
    }

    async fn put(&self, id: &str, body: &Value) -> Answer {
        self.text("PUT", &format!("{USERS}/{id}"), &body.to_string())
            .await
    }

    /// `PATCH` with these operations.
    pub(super) async fn patch(&self, id: &str, operations: Value) -> Answer {
        let body = json!({ "schemas": [PATCH_URN], "Operations": operations });
        self.text("PATCH", &format!("{USERS}/{id}"), &body.to_string())
            .await
    }

    /// `PATCH` of `active` alone.
    pub(super) async fn set(&self, id: &str, active: bool) -> Answer {
        self.patch(
            id,
            json!([{"op": "replace", "path": "active", "value": active}]),
        )
        .await
    }

    pub(super) async fn delete(&self, id: &str) -> Answer {
        self.text("DELETE", &format!("{USERS}/{id}"), "").await
    }

    /// A new account; its id.
    pub(super) async fn made(&self, external_id: &str) -> String {
        let a = self.post(&user(external_id, &name_of(external_id))).await;
        assert_eq!(a.status, 201, "{a:?}");
        a.id()
    }
}

/// The `userName` that the tests give to the person `external_id`.
fn name_of(external_id: &str) -> String {
    format!("Name.Of.{external_id}@example.com")
}

/// The body of a create, without `active`.
pub(super) fn user(external_id: &str, user_name: &str) -> Value {
    json!({ "schemas": [USER_URN], "externalId": external_id, "userName": user_name })
}

/// `body` with `member` set to `value`.
pub(super) fn with(mut body: Value, member: &str, value: Value) -> Value {
    body[member] = value;
    body
}

/// A read of the admin API as `[admin] token`.
async fn admin_get(h: &H, path: &str) -> Value {
    let r = client()
        .get(h.admin.url(path))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let body: Value = r.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

/// Every account, as an admin sees it.
async fn accounts(h: &H) -> Vec<Value> {
    let body = admin_get(h, "/admin/console/accounts?limit=1000").await;
    assert_eq!(body["next_cursor"], Value::Null);
    body["accounts"].as_array().unwrap().clone()
}

/// The account of a person, as an admin sees it.
async fn seen(h: &H, external_id: &str) -> Value {
    accounts(h)
        .await
        .into_iter()
        .find(|a| a["external_id"] == external_id)
        .unwrap_or_else(|| panic!("no account of {external_id}"))
}

/// The state and the mark of a person's account.
pub(super) async fn state_of(h: &H, external_id: &str) -> (String, bool) {
    let a = seen(h, external_id).await;
    let usable = a["state"] == "active" && a["held"] == false;
    assert_eq!(a["may_sign_in"], usable, "{a}");
    (
        a["state"].as_str().unwrap().to_owned(),
        a["held"].as_bool().unwrap(),
    )
}

pub(super) fn is(state: &str, held: bool) -> (String, bool) {
    (state.to_owned(), held)
}

/// The records of a person, found as an admin finds them: by the digest that the list of the
/// accounts shows. Each as its tool, its decision and its reason.
async fn trail(h: &H, external_id: &str) -> Vec<(String, String, String)> {
    let digest = seen(h, external_id).await["records_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    records_by(h, &digest).await
}

pub(super) async fn records_by(h: &H, digest: &str) -> Vec<(String, String, String)> {
    let found = admin_get(
        h,
        &format!("/admin/audit?limit=1000&arguments_digest={digest}"),
    )
    .await;
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    found["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let r = &e["record"];
            assert_eq!(
                r["originating_subject"], "urn:attenuo:admin:scim:test-idp",
                "{r}"
            );
            (text(&r["tool"]), text(&r["decision"]), text(&r["reason"]))
        })
        .collect()
}

/// Records as [`trail`] gives them.
pub(super) fn told(records: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
    records
        .iter()
        .map(|(t, d, r)| ((*t).to_owned(), (*d).to_owned(), (*r).to_owned()))
        .collect()
}

/// How many records the audit log has.
pub(super) async fn log_length(h: &H) -> u64 {
    admin_get(h, "/admin/audit?limit=1").await["head"]
        .as_u64()
        .unwrap()
}

/// The value of a sample in the metrics.
fn sample(h: &H, name: &str) -> f64 {
    let text = h.state.metrics.render();
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no {name}"))
        .parse()
        .unwrap()
}
