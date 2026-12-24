//! `GET /admin/console/accounts` and `GET /admin/console/groups` (ADR-0045 section 8): the accounts
//! and the groups of the identity provider, for an admin. Platform routes, on the admin API and on
//! the console listener. The provider's own listener does not have them, and its token does not work
//! here.
//!
//! They show what the provider cannot read: the marks `held` and `incomplete`, the accounts that were
//! deleted, and the digest that finds the records of a person or of a group.

use std::sync::Arc;

use attenuo_audit::{ConsoleAccount, ConsoleGroup};
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use super::accounts::{records_digest, Accounts};
use super::group_calls::{self, Groups};
use super::users::rfc3339;
use crate::error::ApiError;
use crate::routes::page;
use crate::state::AppState;

/// `limit` when it is not given.
const DEFAULT_PAGE: usize = 100;
/// The largest `limit`.
const MAX_PAGE: usize = 1000;

/// Query string of both routes.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct PageQuery {
    /// The `next_cursor` of the previous page ([`crate::routes::page`]).
    cursor: Option<String>,
    /// Page size (default 100, at most 1000).
    limit: Option<usize>,
}

/// The part of a list that a call asks for. The position in its cursor is a number of rows.
#[derive(Clone, Copy)]
struct Part {
    list: page::List,
    offset: usize,
    limit: usize,
}

impl Part {
    const DIRECTION: page::Direction = page::Direction::Ascending;

    fn of(state: &AppState, list: page::List, q: &PageQuery) -> Result<Self, ApiError> {
        if state.console_scim().is_none() {
            return Err(ApiError::not_found(
                "the accounts of an identity provider are not configured ([admin_ui.scim])",
            ));
        }
        let limit = page::limit(q.limit, DEFAULT_PAGE, MAX_PAGE)?;
        // A cursor holds no zero, so it holds one more than the number of rows before the page.
        let after = page::decode(q.cursor.as_deref(), list, Self::DIRECTION)?;
        let offset = after.map_or(0, |p| usize::try_from(p - 1).unwrap_or(usize::MAX));
        Ok(Self {
            list,
            offset,
            limit,
        })
    }

    /// The cursor of the page behind one of `rows` rows; `None` when it is the last of `total`.
    fn next(self, rows: usize, total: usize) -> Option<String> {
        let next = self.offset.saturating_add(rows);
        (rows > 0 && next < total).then(|| {
            let position = u64::try_from(next).unwrap_or(u64::MAX - 1) + 1;
            page::encode(self.list, Self::DIRECTION, position)
        })
    }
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
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let part = Part::of(&state, page::List::ConsoleAccounts, &q)?;
    state
        .blocking(move |state| {
            let accounts = Accounts::of(state)
                .ok_or_else(|| ApiError::internal("[admin_ui.scim] without its accounts"))?;
            let (issuer, store) = (accounts.issuer(), accounts.store());
            let page = store.console_list_accounts(issuer, true, part.offset, part.limit)?;
            let ids: Vec<String> = page.rows.iter().map(|a| a.id.clone()).collect();
            let groups = store.console_groups_of_accounts(issuer, &ids)?;
            let shown = page
                .rows
                .iter()
                .map(|a| shown_account(a, groups.get(&a.id).map_or(&[], Vec::as_slice)))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Json(json!({
                "issuer": issuer,
                "accounts": shown,
                "total": page.total,
                "max_accounts": accounts.max_accounts(),
                "next_cursor": part.next(page.rows.len(), page.total),
            })))
        })
        .await
}

/// `GET /admin/console/groups?cursor=&limit=` (role `admin`): every group of the provider, the oldest
/// first, with the number of its members. Without it nobody could see a group that has none, nor the
/// mark that a member may be missing.
///
/// The position in the cursor is a number of groups, as in [`list_accounts`]. A group that is deleted
/// while someone reads the list moves those behind it, so one can be missed.
///
/// # Errors
///
/// As [`list_accounts`].
pub(crate) async fn list_groups(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PageQuery>,
) -> Result<Json<Value>, ApiError> {
    let part = Part::of(&state, page::List::ConsoleGroups, &q)?;
    state
        .blocking(move |state| {
            let accounts = Accounts::of(state)
                .ok_or_else(|| ApiError::internal("[admin_ui.scim] without its groups"))?;
            let groups = Groups::new(&accounts);
            let (issuer, store) = (groups.issuer(), groups.store());
            let page = store.console_list_groups(issuer, part.offset, part.limit)?;
            let ids: Vec<String> = page.rows.iter().map(|g| g.id.clone()).collect();
            let sizes = store.console_group_sizes(issuer, &ids)?;
            let counts = store.console_count_groups(issuer)?;
            let shown = page
                .rows
                .iter()
                .map(|g| shown_group(g, sizes.get(&g.id).copied().unwrap_or(0)))
                .collect::<Result<Vec<_>, _>>()?;
            let (max_groups, max_members) = groups.caps();
            Ok(Json(json!({
                "issuer": issuer,
                "groups": shown,
                "total": page.total,
                "max_groups": max_groups,
                "members": counts.members,
                "max_members": max_members,
                "next_cursor": part.next(page.rows.len(), page.total),
            })))
        })
        .await
}

fn shown_account(account: &ConsoleAccount, groups: &[ConsoleGroup]) -> Result<Value, ApiError> {
    let time = |unix| rfc3339(unix).map_err(ApiError::internal);
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| json!({ "id": g.id, "display_name": g.display_name }))
        .collect();
    Ok(json!({
        "id": account.id,
        "external_id": account.external_id,
        "user_name": account.user_name,
        "state": account.state.as_str(),
        "held": account.held,
        "may_sign_in": account.usable(),
        "groups": groups,
        "created_at": time(account.created_at)?,
        "updated_at": time(account.updated_at)?,
        "last_change": account.last_change,
        "records_digest": records_digest(&account.issuer, &account.external_id),
    }))
}

fn shown_group(group: &ConsoleGroup, members: usize) -> Result<Value, ApiError> {
    let time = |unix| rfc3339(unix).map_err(ApiError::internal);
    Ok(json!({
        "id": group.id,
        "display_name": group.display_name,
        "external_id": group.external_id,
        "incomplete": group.incomplete,
        "members": members,
        "created_at": time(group.created_at)?,
        "updated_at": time(group.updated_at)?,
        "records_digest": group_calls::records_digest(&group.issuer, &group.id),
    }))
}
