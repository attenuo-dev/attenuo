//! `/scim/v2/Groups`: the groups of console accounts (RFC 7644 sections 3.3 to 3.6).
//!
//! **A group gives nothing.** No role comes from it, and no call here changes whether a person may
//! sign in. Whoever leaves one is signed out, and signs in again with the claims that the provider
//! gives then.
//!
//! An answer shows `externalId`, `displayName` and `members`. The mark that a member may be missing
//! ([`attenuo_audit::ConsoleGroup::incomplete`]) is not a part of the resource;
//! `GET /admin/console/groups` shows it. The members are looked up only when the answer shows them:
//! there can be many.

use std::sync::Arc;

use attenuo_audit::{ConsoleAccount, ConsoleGroup, ConsoleGroupWithMembers};
use axum::extract::{FromRequestParts, Path, RawQuery, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::Serialize;
use serde_json::{json, Map, Value};

use super::accounts::in_store;
use super::body::Held;
use super::filter::GroupFilter;
use super::group_calls::Groups;
use super::group_read::{self, GroupCall};
use super::names::{GROUP_URN, LIST_URN};
use super::project::Projection;
use super::query;
use super::read::Kind;
use super::store_places::Turn;
use super::users::{apart, check_media_type, location_of, shown_time};
use super::{limits, no_content, scim_json, ScimError};
use crate::state::AppState;

/// `GET /scim/v2/Groups`: the groups with a `displayName`, the one with an `externalId`, or a page
/// of all of them, the oldest first. A name that no group has gives an empty list.
///
/// # Errors
///
/// 400 for a filter that is not served or a parameter that cannot be read; 500 at a store fault.
pub(crate) async fn list(
    State(state): State<Arc<AppState>>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    let raw = raw.as_deref();
    let shown = Shown::read(raw)?;
    let filter = query::group_filter(raw)?;
    let paging = query::paging(raw)?;
    in_store(
        &state,
        Turn::Others,
        move |accounts| {
            let groups = Groups::new(accounts);
            let (issuer, store) = (groups.issuer(), groups.store());
            let (rows, total) = match &filter {
                None => {
                    let page = store.console_list_groups(issuer, paging.offset(), paging.count)?;
                    (page.rows, page.total)
                }
                Some(filter) => {
                    let found = match filter {
                        GroupFilter::DisplayName(name) => {
                            store.console_groups_by_display_name(issuer, name)?
                        }
                        GroupFilter::ExternalId(id) => store
                            .console_group_by_external_id(issuer, id)?
                            .into_iter()
                            .collect(),
                    };
                    let total = found.len();
                    (paging.part_of(found), total)
                }
            };
            let rows = rows
                .into_iter()
                // A group that was deleted since the list was read is not in the answer.
                .filter_map(|row| shown.look_up(&groups, row).transpose())
                .collect::<Result<Vec<_>, _>>()?;
            Ok((shown, rows, total))
        },
        move |(shown, rows, total)| answer_list(&shown, &rows, total, paging),
    )
    .await
}

fn answer_list(
    shown: &Shown,
    rows: &[ConsoleGroupWithMembers],
    total: usize,
    paging: query::Paging,
) -> Result<Response, ScimError> {
    let resources = rows
        .iter()
        .map(|group| shown.resource(group))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(scim_json(
        StatusCode::OK,
        &List {
            schemas: [LIST_URN],
            total_results: total,
            start_index: paging.start_index,
            items_per_page: resources.len(),
            resources,
        },
    ))
}

/// `GET /scim/v2/Groups/{id}`.
///
/// # Errors
///
/// 404 for an id that no group has, and one of another issuer.
pub(crate) async fn show(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ScimError> {
    let shown = Shown::read(raw.as_deref())?;
    in_store(
        &state,
        Turn::Others,
        move |accounts| {
            let groups = Groups::new(accounts);
            let row = groups
                .store()
                .console_group_row(groups.issuer(), &id)?
                .ok_or_else(ScimError::no_such_resource)?;
            shown.now(&groups, row).map(|group| (shown, group))
        },
        |(shown, group)| Ok(scim_json(StatusCode::OK, &shown.resource(&group)?)),
    )
    .await
}

/// `POST /scim/v2/Groups`: a new group with its members.
///
/// # Errors
///
/// 409 `uniqueness` for a group that is there: found by its `externalId`, or without one by its
/// name among those that have none. Whoever is a member there and not on the list of the call was
/// signed out, and all members were at another name. 400 for a body that is not read and for a
/// member that is not known: the group is stored with the members that are known. 507 for a full
/// table. An answer that comes before the body is read as JSON (401, 408, 413, 415, 429, 503) does
/// nothing.
pub(crate) async fn create(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ScimError> {
    let call = Call::read(&state, Kind::Create, req).await?;
    in_store(
        &state,
        Turn::Group,
        move |accounts| {
            let groups = Groups::new(accounts);
            let group = groups.create(call.call, call.refused)?;
            let group = call.shown.now(&groups, group)?;
            Ok((call.shown, group, call.held))
        },
        |(shown, group, _held)| {
            let location = HeaderValue::from_str(&location(&group.group))
                .map_err(|e| ScimError::from(crate::error::ApiError::internal(e)))?;
            let mut answer = scim_json(StatusCode::CREATED, &shown.resource(&group)?);
            answer.headers_mut().insert(header::LOCATION, location);
            Ok(answer)
        },
    )
    .await
}

/// `PUT /scim/v2/Groups/{id}`: the whole group. Whoever is not on its list leaves it. Without a list
/// everyone does.
///
/// # Errors
///
/// 404 for an id that no group has; 400, 409 and 507 for what is not taken. Whoever leaves the group
/// was signed out all the same, and every other part that can be stored is stored. An answer that
/// comes before the body is read as JSON (401, 408, 413, 415, 429, 503) does nothing: the provider
/// has to send the call again.
pub(crate) async fn replace(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ScimError> {
    let call = Call::read(&state, Kind::Replace, req).await?;
    in_store(
        &state,
        Turn::Group,
        move |accounts| {
            let groups = Groups::new(accounts);
            let group = groups.change(&call.id, call.call, false, call.refused)?;
            let group = call.shown.now(&groups, group)?;
            Ok((call.shown, group, call.held))
        },
        |(shown, group, _held)| Ok(scim_json(StatusCode::OK, &shown.resource(&group)?)),
    )
    .await
}

/// `PATCH /scim/v2/Groups/{id}`: a list of operations, all or none (RFC 7644 section 3.5.2). The
/// answer is a 204, or a 200 with the group when the call says what to show of it. The list of
/// members can be long, and a provider that adds one person does not want to have it back.
///
/// # Errors
///
/// As [`replace`], but a refused call leaves the group as it is. Whoever it takes out was signed
/// out.
pub(crate) async fn patch(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Result<Response, ScimError> {
    let call = Call::read(&state, Kind::Patch, req).await?;
    in_store(
        &state,
        call.turn(),
        move |accounts| {
            let groups = Groups::new(accounts);
            let group = groups.change(&call.id, call.call, true, call.refused)?;
            let asked = call.shown.projection != Projection::All;
            let group = asked.then(|| call.shown.now(&groups, group)).transpose()?;
            Ok((call.shown, group, call.held))
        },
        |(shown, group, _held)| match &group {
            Some(group) => Ok(scim_json(StatusCode::OK, &shown.resource(group)?)),
            None => Ok(no_content()),
        },
    )
    .await
}

/// `DELETE /scim/v2/Groups/{id}`: 204. Every member is signed out.
///
/// # Errors
///
/// 404 for an id that no group has, a second time too.
pub(crate) async fn delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response, ScimError> {
    in_store(
        &state,
        Turn::Group,
        move |accounts| Groups::new(accounts).delete(&id),
        |()| Ok(no_content()),
    )
    .await
}

/// A call whose body was read.
struct Call {
    call: GroupCall,
    shown: Shown,
    /// What is wrong with the call beside its body: a mistake in what the answer is to show. What the
    /// body takes away counts all the same.
    refused: Option<ScimError>,
    /// The id in the path; empty for a create.
    id: String,
    /// The part of the bound of long bodies, until the call ends.
    held: Held,
}

impl Call {
    /// The turn of a `PATCH`. Only a short removal does not wait in the order of the other changes of
    /// groups ([`super::store_places`]).
    fn turn(&self) -> Turn {
        let shows_members = self.shown.projection != Projection::All && self.shown.shows_members();
        if self.call.is_short_removal() && !shows_members {
            Turn::Short
        } else {
            Turn::Group
        }
    }

    /// Read the call, and count it in its share of the minute.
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
        let projection = query::projection(GROUP_URN, parts.uri.query());
        let body = match check_media_type(&parts.headers) {
            Ok(()) => {
                let limits = limits::limits_of(state)?;
                let wait = state.limits.body_timeout();
                limits.long_bodies.read(&parts, body, wait).await
            }
            Err(e) => Err(e),
        };
        let body = match body {
            Ok(body) => body,
            Err(e) => {
                // The other calls were counted before their body came.
                if kind == Kind::Patch {
                    limits::count_body(state, false)?;
                }
                return Err(e);
            }
        };
        // Blocking, because a list of members can be long. It makes no store call, so it needs no
        // place there.
        let most = limits::limits_of(state)?.most_ids();
        let (call, held) = state
            .blocking(move |_| {
                let call = group_read::read(kind, body.bytes(), most);
                (call, body.into_held())
            })
            .await;
        if kind == Kind::Patch {
            limits::count_body(state, call.takes_away())?;
        }
        let (projection, refused) = apart(projection);
        Ok(Self {
            call,
            shown: Shown::of(projection),
            refused,
            id,
            held,
        })
    }
}

/// What an answer shows of a group.
struct Shown {
    projection: Projection,
    /// Whether it shows each of [`PARTS`] of a member.
    parts: [bool; PARTS.len()],
}

/// The parts of a member.
const PARTS: [&str; 3] = ["value", "$ref", "type"];

impl Shown {
    fn read(raw: Option<&str>) -> Result<Self, ScimError> {
        query::projection(GROUP_URN, raw).map(Self::of)
    }

    fn of(projection: Projection) -> Self {
        let parts = PARTS.map(|part| projection.shows_part("members", part));
        Self { projection, parts }
    }

    fn shows_members(&self) -> bool {
        self.parts.contains(&true)
    }

    /// `row` with its members, when they are shown; `None` when it is gone since.
    fn look_up(
        &self,
        groups: &Groups<'_>,
        row: ConsoleGroup,
    ) -> Result<Option<ConsoleGroupWithMembers>, ScimError> {
        if self.shows_members() {
            Ok(groups.store().console_group(groups.issuer(), &row.id)?)
        } else {
            Ok(Some(ConsoleGroupWithMembers {
                group: row,
                members: Vec::new(),
            }))
        }
    }

    /// The group `row` as it is now, for the answer.
    ///
    /// # Errors
    ///
    /// 404 when another call has deleted it.
    fn now(
        &self,
        groups: &Groups<'_>,
        row: ConsoleGroup,
    ) -> Result<ConsoleGroupWithMembers, ScimError> {
        self.look_up(groups, row)?
            .ok_or_else(ScimError::no_such_resource)
    }

    /// The group as a SCIM group, with the parts that are asked for. A group without a member has no
    /// `members`: for SCIM that is the same as an empty list (RFC 7643 section 2.5).
    fn resource<'a>(
        &'a self,
        group: &'a ConsoleGroupWithMembers,
    ) -> Result<Resource<'a>, ScimError> {
        let ConsoleGroupWithMembers { group, members } = group;
        let mut fields = Map::new();
        fields.insert("schemas".into(), json!([GROUP_URN]));
        fields.insert("id".into(), json!(group.id));
        if let Some(external_id) = &group.external_id {
            fields.insert("externalId".into(), json!(external_id));
        }
        fields.insert("displayName".into(), json!(group.display_name));
        fields.insert(
            "meta".into(),
            json!({
                "resourceType": "Group",
                "created": shown_time(group.created_at)?,
                "lastModified": shown_time(group.updated_at)?,
                "location": location(group),
            }),
        );
        Ok(Resource {
            fields: self.projection.apply(fields),
            members: Members {
                members,
                parts: self.parts,
            },
        })
    }
}

/// Where the group is, as [`location_of`] says it for an account.
fn location(group: &ConsoleGroup) -> String {
    format!("/scim/v2/Groups/{}", group.id)
}

/// A list of groups (RFC 7644 section 3.4.2).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct List<'a> {
    schemas: [&'static str; 1],
    total_results: usize,
    start_index: usize,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    resources: Vec<Resource<'a>>,
}

/// One group in an answer. Its members are written from the accounts one after the other, and not
/// put into a tree of JSON values first.
struct Resource<'a> {
    fields: Map<String, Value>,
    members: Members<'a>,
}

struct Members<'a> {
    members: &'a [ConsoleAccount],
    parts: [bool; PARTS.len()],
}

struct Member<'a>(&'a ConsoleAccount, [bool; PARTS.len()]);

impl Serialize for Resource<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        for (key, value) in &self.fields {
            map.serialize_entry(key, value)?;
        }
        if !self.members.members.is_empty() {
            map.serialize_entry("members", &self.members)?;
        }
        map.end()
    }
}

impl Serialize for Members<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut list = s.serialize_seq(Some(self.members.len()))?;
        for account in self.members {
            list.serialize_element(&Member(account, self.parts))?;
        }
        list.end()
    }
}

impl Serialize for Member<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Self(account, shown) = self;
        let mut map = s.serialize_map(None)?;
        let reference = location_of(&account.id);
        let values = [account.id.as_str(), reference.as_str(), "User"];
        for ((part, value), shown) in PARTS.iter().zip(values).zip(shown) {
            if *shown {
                map.serialize_entry(part, value)?;
            }
        }
        map.end()
    }
}
