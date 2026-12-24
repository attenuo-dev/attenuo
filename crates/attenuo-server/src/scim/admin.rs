//! `GET /admin/console/accounts` (ADR-0045 section 8): the accounts of the identity provider, for
//! an admin. A platform route, on the admin API and on the console listener. The provider's own
//! listener does not have it, and its token does not work here.
//!
//! It shows what the provider cannot read: the mark `held`, the accounts that were deleted, and the
//! digest that finds the records of a person.

use std::sync::Arc;

use attenuo_audit::ConsoleAccount;
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use super::accounts::{records_digest, Accounts};
use super::users::rfc3339;
use crate::error::ApiError;
use crate::routes::page;
use crate::state::AppState;

/// `limit` when it is not given.
const DEFAULT_PAGE: usize = 100;
/// The largest `limit`.
const MAX_PAGE: usize = 1000;

/// Query string of `GET /admin/console/accounts`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct AccountsQuery {
    /// The `next_cursor` of the previous page ([`crate::routes::page`]).
    cursor: Option<String>,
    /// Page size (default 100, at most 1000).
    limit: Option<usize>,
}

/// `GET /admin/console/accounts?cursor=&limit=` (role `admin`): every account of the provider, the
/// oldest first, deleted ones too.
///
/// The position in the cursor is a number of accounts. An account is never removed, and a new one
/// comes at the end, but for two cases. A deleted account that is created again leaves its place
/// and is last then, so an account behind it can be missed. And the order is that of `created_at`,
/// in whole seconds, then of the id: a new account can go in front of others of the same second, or
/// of a node whose clock was ahead. Whoever is reading the list at that moment can see one account
/// twice and miss the new one.
///
/// # Errors
///
/// 404 `not_found` without `[admin_ui.scim]`; 400 `invalid_cursor` and `invalid_request` for the
/// paging parameters; 500 on a store fault.
pub(crate) async fn list_accounts(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AccountsQuery>,
) -> Result<Json<Value>, ApiError> {
    if state.console_scim().is_none() {
        return Err(ApiError::not_found(
            "the accounts of an identity provider are not configured ([admin_ui.scim])",
        ));
    }
    let dir = page::Direction::Ascending;
    let limit = page::limit(q.limit, DEFAULT_PAGE, MAX_PAGE)?;
    // A cursor holds no zero, so it holds one more than the number of accounts before the page.
    let after = page::decode(q.cursor.as_deref(), page::List::ConsoleAccounts, dir)?;
    let offset = after.map_or(0, |p| usize::try_from(p - 1).unwrap_or(usize::MAX));
    state
        .blocking(move |state| {
            let accounts = Accounts::of(state)
                .ok_or_else(|| ApiError::internal("[admin_ui.scim] without its accounts"))?;
            let issuer = accounts.issuer();
            let page = accounts
                .store()
                .console_list_accounts(issuer, true, offset, limit)?;
            let next = offset.saturating_add(page.rows.len());
            let next = (!page.rows.is_empty() && next < page.total)
                .then(|| u64::try_from(next).unwrap_or(u64::MAX - 1) + 1);
            Ok(Json(json!({
                "issuer": issuer,
                "accounts": page.rows.iter().map(shown).collect::<Result<Vec<_>, _>>()?,
                "total": page.total,
                "max_accounts": accounts.max_accounts(),
                "next_cursor": next.map(|p| page::encode(page::List::ConsoleAccounts, dir, p)),
            })))
        })
        .await
}

fn shown(account: &ConsoleAccount) -> Result<Value, ApiError> {
    let time = |unix| rfc3339(unix).map_err(ApiError::internal);
    Ok(json!({
        "id": account.id,
        "external_id": account.external_id,
        "user_name": account.user_name,
        "state": account.state.as_str(),
        "held": account.held,
        "may_sign_in": account.usable(),
        "created_at": time(account.created_at)?,
        "updated_at": time(account.updated_at)?,
        "last_change": account.last_change,
        "records_digest": records_digest(&account.issuer, &account.external_id),
    }))
}
