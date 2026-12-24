//! `/scim/v2/Users`: the accounts of console operators (RFC 7644 sections 3.3 to 3.6).
//!
//! An answer shows what is stored of an account: `externalId`, `userName` and `active`. A mark that
//! blocks a person beside that ([`attenuo_audit::ConsoleAccount::held`]) is not a part of the
//! resource; `GET /admin/console/accounts` shows it.

use std::sync::Arc;

use attenuo_audit::{AccountState, ConsoleAccount};
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Path, RawQuery, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Extension;
use serde_json::{json, Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::accounts::{change_in_store, in_store, Accounts};
use super::arrivals::Arrival;
use super::filter::Filter;
use super::names::{LIST_URN, USER_URN};
use super::project::Projection;
use super::query;
use super::read::{self, Kind, UserCall};
use super::store_places::Turn;
use super::{limits, no_content, scim_json, ScimError};
use crate::state::AppState;

/// `GET /scim/v2/Users`: one account by `userName` or `externalId`, or a page of all of them, the
/// oldest first. A name that nobody has gives an empty list.
///
/// # Errors
///
/// 400 for a filter that is not served or a parameter that cannot be read; 500 at a store fault.
pub(crate) async fn list(
    State(state): State<Arc<AppState>>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    let raw = raw.as_deref();
    let projection = query::projection(USER_URN, raw)?;
    let filter = query::user_filter(raw)?;
    let paging = query::paging(raw)?;
    let (rows, total) = in_store(
        &state,
        Turn::Others,
        move |accounts| {
            let (issuer, store) = (accounts.issuer(), accounts.store());
            let found = match &filter {
                Some(Filter::UserName(name)) => store.console_account_by_user_name(issuer, name)?,
                Some(Filter::ExternalId(id)) => store.console_account_by_external_id(issuer, id)?,
                None => {
                    let page = store.console_list_accounts(
                        issuer,
                        false,
                        paging.offset(),
                        paging.count,
                    )?;
                    return Ok((page.rows, page.total));
                }
            };
            let total = usize::from(found.is_some());
            Ok((paging.part_of(found.into_iter().collect()), total))
        },
        Ok,
    )
    .await?;
    let resources = rows
        .iter()
        .map(|a| resource(a, &projection))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(scim_json(
        StatusCode::OK,
        &json!({
            "schemas": [LIST_URN],
            "totalResults": total,
            "startIndex": paging.start_index,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    ))
}

/// `GET /scim/v2/Users/{id}`.
///
/// # Errors
///
/// 404 for an id that no account has, one that was deleted, and one of another issuer.
pub(crate) async fn show(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    let projection = query::projection(USER_URN, raw.as_deref())?;
    let account = in_store(
        &state,
        Turn::Others,
        move |accounts| {
            accounts
                .store()
                .console_account(accounts.issuer(), &id)?
                .ok_or_else(ScimError::no_such_resource)
        },
        Ok,
    )
    .await?;
    answer(StatusCode::OK, &account, &projection)
}

/// `POST /scim/v2/Users`: a new account, or a deleted one again, with a new id.
///
/// # Errors
///
/// 409 `uniqueness` for a person who has an account, or a `userName` in use; 400 for a body that
/// is not read; 409 when another call took the person's access away meanwhile; 503 when the audit
/// record cannot be written; 507 for a full table. An `active: false` that can be read ends the
/// person's access in every one of these cases, but under `unknown_accounts = "allow"` a person for
/// whom no account is stored may sign in again. An answer that comes before the body is read as
/// JSON (400, 401, 408, 413, 415), a 429 and the 503 `overloaded` end nobody's access. After a 500,
/// and the 503s `not_leader` and `request_timeout`, the call may have been done or not.
pub(crate) async fn create(
    State(state): State<Arc<AppState>>,
    Extension(arrival): Extension<Arc<Arrival>>,
    req: Request,
) -> Result<Response, ScimError> {
    let Call {
        call, projection, ..
    } = Call::read(&state, Kind::Create, req).await?;
    let (projection, refused) = apart(projection);
    let turn = turn_of(&call);
    let create = move |accounts: &Accounts<'_>| accounts.create(&call, refused);
    let account = change_in_store(&state, arrival, turn, create).await?;
    let mut answer = answer(StatusCode::CREATED, &account, &projection)?;
    let location = HeaderValue::from_str(&location(&account))
        .map_err(|e| ScimError::from(crate::error::ApiError::internal(e)))?;
    answer.headers_mut().insert(header::LOCATION, location);
    Ok(answer)
}

/// `PUT /scim/v2/Users/{id}`: the whole user. Without `active` the state stays as it is.
///
/// # Errors
///
/// 404 for an id that no account has; 400 and 409 for what is not taken; 409 when another call took
/// the person's access away meanwhile; 503 when the audit record of a block that is lifted cannot be
/// written. An `active: false` that can be read blocks the account in every case but the 404: it is
/// `inactive` then. An answer that comes before the body is read as JSON (400, 401, 408, 413, 415),
/// a 429 and the 503 `overloaded` block nobody: the provider has to send the call again. So it has
/// to after a 500 and the 503s `not_leader` and `request_timeout`, after which the call may have
/// been done or not.
pub(crate) async fn replace(
    State(state): State<Arc<AppState>>,
    Extension(arrival): Extension<Arc<Arrival>>,
    req: Request,
) -> Result<Response, ScimError> {
    update(state, arrival, Kind::Replace, req).await
}

/// `PATCH /scim/v2/Users/{id}`: a list of operations, all or none (RFC 7644 section 3.5.2). The
/// answer is always a 200 with the account.
///
/// # Errors
///
/// As [`replace`]. A refused call leaves the account as it is, and an `active: false` in it blocks
/// the person with the mark beside it.
pub(crate) async fn patch(
    State(state): State<Arc<AppState>>,
    Extension(arrival): Extension<Arc<Arrival>>,
    req: Request,
) -> Result<Response, ScimError> {
    update(state, arrival, Kind::Patch, req).await
}

async fn update(
    state: Arc<AppState>,
    arrival: Arc<Arrival>,
    kind: Kind,
    req: Request,
) -> Result<Response, ScimError> {
    let Call {
        call,
        projection,
        id,
    } = Call::read(&state, kind, req).await?;
    let (projection, refused) = apart(projection);
    let turn = turn_of(&call);
    let account = change_in_store(&state, arrival, turn, move |accounts| {
        accounts.update(&id, &call, kind == Kind::Patch, refused)
    })
    .await?;
    answer(StatusCode::OK, &account, &projection)
}

/// `DELETE /scim/v2/Users/{id}`: 204. The row stays, so that the person stays blocked.
///
/// # Errors
///
/// 404 for an id that no account has, a second time too.
pub(crate) async fn delete(
    State(state): State<Arc<AppState>>,
    Extension(arrival): Extension<Arc<Arrival>>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    let delete = move |accounts: &Accounts<'_>| accounts.delete(&id);
    change_in_store(&state, arrival, Turn::Short, delete).await?;
    Ok(no_content())
}

/// The turn of a call for one account.
fn turn_of(call: &UserCall) -> Turn {
    if call.takes_away() {
        Turn::Short
    } else {
        Turn::Others
    }
}

/// A call with a body.
struct Call {
    call: UserCall,
    /// What the answer shows. A mistake in it refuses the call, and an `active: false` in the body
    /// counts all the same.
    projection: Result<Projection, ScimError>,
    /// The id in the path; empty for a create.
    id: String,
}

impl Call {
    /// Read the call and count it in its share of the minute.
    async fn read(state: &Arc<AppState>, kind: Kind, req: Request) -> Result<Self, ScimError> {
        let (mut parts, body) = req.into_parts();
        let id = match kind {
            Kind::Create => String::new(),
            Kind::Replace | Kind::Patch => {
                let Path(id) = Path::<String>::from_request_parts(&mut parts, state)
                    .await
                    .map_err(|_| ScimError::no_such_resource())?;
                id
            }
        };
        let projection = query::projection(USER_URN, parts.uri.query());
        let read = match check_media_type(&parts.headers) {
            Ok(()) => Bytes::from_request(Request::from_parts(parts, body), state)
                .await
                .map_err(|e| crate::routes::extract::body_rejection(e).into()),
            Err(e) => Err(e),
        };
        let read = read.map(|body| read::read(kind, &body));
        limits::count_body(state, read.as_ref().is_ok_and(UserCall::takes_away))?;
        Ok(Self {
            call: read?,
            projection,
            id,
        })
    }
}

/// The projection, and the refusal in its place.
pub(super) fn apart(projection: Result<Projection, ScimError>) -> (Projection, Option<ScimError>) {
    match projection {
        Ok(projection) => (projection, None),
        Err(e) => (Projection::All, Some(e)),
    }
}

/// Whether a body can be read.
///
/// # Errors
///
/// 415 for another `Content-Type` than SCIM's or JSON's.
pub(super) fn check_media_type(headers: &HeaderMap) -> Result<(), ScimError> {
    if is_json(headers) {
        return Ok(());
    }
    Err(ScimError::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        None,
        "the body must be application/scim+json or application/json",
    ))
}

/// Whether the one `Content-Type` is SCIM's or JSON's, with or without parameters.
fn is_json(headers: &HeaderMap) -> bool {
    let mut all = headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(value), None) = (all.next(), all.next()) else {
        return false;
    };
    value.to_str().is_ok_and(|v| {
        let media = v.split(';').next().unwrap_or_default().trim();
        ["application/scim+json", "application/json"]
            .iter()
            .any(|m| media.eq_ignore_ascii_case(m))
    })
}

/// Where the account is, from the root of the listener. Without a host: a host could only come from
/// the request. RFC 7643 section 2.3.7 allows a relative reference, and from the address of the
/// call as from the base of the API this one gives the same address.
fn location(account: &ConsoleAccount) -> String {
    location_of(&account.id)
}

/// The same for an account of which only the id is known.
pub(super) fn location_of(id: &str) -> String {
    format!("/scim/v2/Users/{id}")
}

fn answer(
    status: StatusCode,
    account: &ConsoleAccount,
    projection: &Projection,
) -> Result<Response, ScimError> {
    Ok(scim_json(
        status,
        &Value::Object(resource(account, projection)?),
    ))
}

/// The account as a SCIM user, with the parts that `projection` asks for.
fn resource(
    account: &ConsoleAccount,
    projection: &Projection,
) -> Result<Map<String, Value>, ScimError> {
    let mut user = Map::new();
    user.insert("schemas".into(), json!([USER_URN]));
    user.insert("id".into(), json!(account.id));
    user.insert("externalId".into(), json!(account.external_id));
    user.insert("userName".into(), json!(account.user_name));
    user.insert(
        "active".into(),
        json!(account.state == AccountState::Active),
    );
    user.insert(
        "meta".into(),
        json!({
            "resourceType": "User",
            "created": shown_time(account.created_at)?,
            "lastModified": shown_time(account.updated_at)?,
            "location": location(account),
        }),
    );
    Ok(projection.apply(user))
}

/// [`rfc3339`] for an answer.
pub(super) fn shown_time(unix: i64) -> Result<String, ScimError> {
    rfc3339(unix).map_err(|e| crate::error::ApiError::internal(e).into())
}

/// A stored time as RFC 3339.
///
/// # Errors
///
/// A time that no store writes.
pub(crate) fn rfc3339(unix: i64) -> Result<String, String> {
    OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|e| e.to_string())?
        .format(&Rfc3339)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_media_types_are_taken_in_any_case_and_with_parameters() {
        for (types, taken) in [
            (vec!["application/scim+json"], true),
            (vec!["application/json"], true),
            (vec!["Application/SCIM+JSON; charset=utf-8"], true),
            (vec!["application/json;charset=UTF-8"], true),
            (vec![], false),
            (vec!["text/json"], false),
            (vec!["application/jsonp"], false),
            (vec!["application/x-www-form-urlencoded"], false),
            (vec!["application/json", "text/plain"], false),
        ] {
            let mut headers = HeaderMap::new();
            for t in &types {
                headers.append(header::CONTENT_TYPE, HeaderValue::from_static(t));
            }
            assert_eq!(is_json(&headers), taken, "{types:?}");
        }
    }
}
