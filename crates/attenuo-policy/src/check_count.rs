//! How much work it is to check a policy set against a schema.
//!
//! Cedar's validator goes over every policy once for each request the schema describes: an
//! action with a type of principal and a type of resource. It reads the scope each time, and
//! the rest where the scope takes the request. Both are counted here before Cedar validates, so
//! that the number bounds the time and the memory that a tenant's policies can take.
//!
//! One check is about the time Cedar takes for two requests that a plain scope does not take, and
//! for 20 bytes of a condition. What costs more than its length counts more: a list of actions
//! in the scope, an `in`, and what Cedar does for each mistake it finds. It looks for the name
//! that was meant among all that are there, and keeps every mistake until the end. So a set
//! with this bound is validated policy by policy, up to the first one with a mistake, and what
//! the mistakes of a policy could cost counts for that policy alone.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Write as _};

use cedar_policy::{
    ActionConstraint, EntityTypeName, EntityUid, Policy, PolicyId, PolicySet, PrincipalConstraint,
    ResourceConstraint, Schema, Template, ValidationMode, ValidationResult, Validator,
};
use serde_json::Value;

use crate::schema_size::{full, named_type};

/// The most bytes of one policy, as it is written, with its annotations, comments and spaces.
/// Much of what a policy costs grows faster than its length, so this holds the difference
/// between the count and the time small.
const MAX_BYTES_OF_ONE: usize = 20_000;
/// This many requests that a plain scope does not take are one check.
const PASSED_PER_CHECK: u64 = 2;
/// This many bytes of a condition are one check.
const BYTES_PER_CHECK: u64 = 20;
/// This many parts of a condition that Cedar reads once more than they are written are one check.
const REPEATED_PER_CHECK: u64 = 2;
/// This many actions named in the list of a scope are one check, for each request.
const LISTED_PER_CHECK: u64 = 2;
/// This many actions in the groups that a policy names are one check, for each request.
const GROUPED_PER_CHECK: u64 = 100;
/// An `in` that cannot hold goes over the entity types, the actions and their groups: this many
/// of them are one check.
const DECLARED_PER_CHECK: u64 = 250;
/// The same for the pairs of an action and a group it is in, when the schema has actions in more
/// than one namespace: then Cedar compares the names of the namespaces for each pair.
const NAMED_PAIRS_PER_CHECK: u64 = 10;
/// What a mistake costs, most of all in memory, without the search for the name that was meant.
const MISTAKE: u64 = 10;
/// The search goes over the names of the attributes of a record: this many bytes of them, with
/// [`NAME`] for each, are one check, once more for every [`BYTES_PER_CHECK`] of the name that
/// is searched.
const SEARCHED_PER_CHECK: u64 = 25;
const NAME: u64 = 12;
/// A wrong name of an enumerated entity type is kept with all names of the type: this many are
/// one check.
const CHOICES_PER_CHECK: u64 = 9;
/// The most bytes in the name of an attribute.
const MAX_NAME_BYTES: usize = crate::MAX_NAME_BYTES;
/// Before it looks at the requests, Cedar goes over the entity types and actions once for each
/// policy: this many of them are one check.
const DECLARED_FOR_A_POLICY: u64 = 5;
/// Two types are compared attribute by attribute, through the records inside: this many
/// attributes are one check.
const COMPARED_PER_CHECK: u64 = 12;
/// What `has` and `hasTag` tell is copied at each `&&`, `||` and `if`: this many copies are one
/// check. Telling two apart takes one copy more for every [`PARTS_PER_COPY`] parts of what was
/// tested.
const COPIES_PER_CHECK: u64 = 10;
const PARTS_PER_COPY: u64 = 6;
/// Text is compared too: this many bytes of a string, or characters of a pattern, are one part.
const TEXT_PER_PART: u64 = 200;
const PATTERN_PER_PART: u64 = 10;
/// Two sets are compared again at each level of the sets in them: this many levels, added up
/// for each set, are one check.
const LEVELS_PER_CHECK: u64 = 100;
/// To read an attribute that can be missing is to look among the tests: this many parts of what
/// it is read from are one check, for each time that the tests are halved.
const LOOKED_AT_PER_CHECK: u64 = 100;
/// The most names in the path of a `has` (`principal has a.b.c`): Cedar's time for one grows
/// with the third power.
const MAX_PATH: usize = 10;
/// The most bytes in the id of a policy: each message about the policy has it, twice.
const MAX_ID_BYTES: usize = 200;
/// The most mistakes that are told of one policy, and the most warnings of a set.
const TOLD: usize = 20;
/// The most bytes of each. A message can have the whole of a type.
const MAX_TOLD_BYTES: usize = 2_000;

/// What is counted of an action, with the actions in it when it is a group.
#[derive(Debug, Default, Clone, Copy)]
struct Taken {
    /// The requests of the action.
    requests: u64,
    /// For each of them, what the search for the name of an attribute costs.
    search: u64,
    /// For each of them, what it costs to compare the widest value there is.
    compare: u64,
    /// The actions in it, and itself.
    actions: u64,
}

impl Taken {
    fn and(self, other: Self) -> Self {
        Self {
            requests: self.requests.saturating_add(other.requests),
            search: self.search.saturating_add(other.search),
            compare: self.compare.saturating_add(other.compare),
            actions: self.actions.saturating_add(other.actions),
        }
    }
}

/// A bound on the checks of a policy set, with what the count needs of the schema.
#[derive(Debug, Clone)]
pub(crate) struct Bound {
    max: u64,
    all: Taken,
    of: BTreeMap<EntityUid, Taken>,
    /// What an `in` counts.
    within: u64,
    /// The entity types and the actions.
    declared: u64,
    /// These and the pairs of an action and a group it is in, [`DECLARED_PER_CHECK`] to a check.
    with_pairs: u64,
    /// Each entity type, and those that an entity of it can be in: itself too.
    can_be_in: BTreeMap<String, BTreeSet<String>>,
    /// How many entity types can be in each: itself too.
    below: BTreeMap<String, u64>,
    /// What every principal can be in, and every resource.
    principals: BTreeSet<String>,
    resources: BTreeSet<String>,
    /// The actions in the largest group that has requests of its own, and itself.
    largest: u64,
    /// What each policy counts once, whatever its scope takes.
    of_a_policy: u64,
    types: BTreeSet<String>,
    /// The number of names of each enumerated entity type.
    choices: BTreeMap<String, u64>,
}

impl Bound {
    /// `json` is `schema` in Cedar's JSON form.
    pub(crate) fn new(max: u64, schema: &Schema, json: &Value) -> Result<Self, String> {
        let names = Names::of(json);
        let mut own: BTreeMap<EntityUid, Taken> = BTreeMap::new();
        for action in schema.actions() {
            let one = Taken {
                actions: 1,
                ..Taken::default()
            };
            own.insert(action.clone(), one);
        }
        for request in schema.request_envs() {
            let action = request.action();
            let taken = own.entry(action.clone()).or_default();
            taken.requests += 1;
            taken.search = taken.search.saturating_add(names.search(action));
            taken.compare = taken.compare.saturating_add(names.compare(action));
        }
        let actions = schema.action_entities().map_err(|e| e.to_string())?;
        let mut of = own.clone();
        let mut pairs = 0u64;
        for (action, taken) in &own {
            for group in actions.ancestors(action).into_iter().flatten() {
                pairs += 1;
                let group = of.entry(group.clone()).or_default();
                *group = group.and(*taken);
            }
        }
        let types: BTreeSet<String> = schema.entity_types().map(ToString::to_string).collect();
        let declared = own.len() as u64 + types.len() as u64;
        let spaces: BTreeSet<_> = own.keys().map(EntityUid::type_name).collect();
        let pairs_per_check = match spaces.len() {
            0 | 1 => DECLARED_PER_CHECK,
            _ => NAMED_PAIRS_PER_CHECK,
        };
        let mut can_be_in: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for kind in schema.entity_types() {
            let of = schema.ancestors(kind).into_iter().flatten().chain([kind]);
            can_be_in.insert(kind.to_string(), of.map(ToString::to_string).collect());
        }
        let mut below: BTreeMap<String, u64> = BTreeMap::new();
        for above in can_be_in.values().flatten() {
            *below.entry(above.clone()).or_default() += 1;
        }
        let asked = own.iter().filter(|(_, taken)| taken.requests > 0);
        let largest = asked.map(|(action, _)| of[action].actions).max();
        Ok(Self {
            max,
            all: own.values().copied().fold(Taken::default(), Taken::and),
            of,
            within: pairs / pairs_per_check + declared / DECLARED_PER_CHECK,
            declared,
            with_pairs: pairs
                .saturating_mul(DECLARED_PER_CHECK / pairs_per_check)
                .saturating_add(declared),
            principals: in_all(&can_be_in, schema.principals()),
            resources: in_all(&can_be_in, schema.resources()),
            can_be_in,
            below,
            largest: largest.unwrap_or(0),
            of_a_policy: declared / DECLARED_FOR_A_POLICY,
            types,
            choices: names.choices,
        })
    }

    pub(crate) fn max(&self) -> u64 {
        self.max
    }

    /// How many entity types and actions Cedar goes over for `principal in uid` (or `resource`)
    /// in a scope, for each request: [`DECLARED_PER_CHECK`] of them are one check. It goes over
    /// the types that can be in the type to the right, and over everything only where no entity
    /// of the type to the left can be in one of the type to the right: `kind` in
    /// `principal is kind in uid`, else each type of `all`.
    fn in_scope(&self, kind: Option<&str>, all: &BTreeSet<String>, uid: &EntityUid) -> u64 {
        let right = uid.type_name();
        let name = right.to_string();
        let below = self.below.get(&name).copied().unwrap_or(0);
        let holds = match kind {
            Some(kind) => self.can_be_in.get(kind),
            None => Some(all),
        };
        if holds.is_some_and(|of| of.contains(&name)) {
            below
        } else if right.basename() == "Action" {
            self.with_pairs
        } else {
            below + self.declared
        }
    }

    /// The most actions of its scope that `of` takes, with repeats: not more requests than
    /// there are.
    fn taken_by(&self, scope: &ActionConstraint) -> Taken {
        let under = |action: &EntityUid| self.of.get(action).copied().unwrap_or_default();
        match scope {
            ActionConstraint::Any => Taken {
                actions: 0,
                ..self.all
            },
            ActionConstraint::Eq(action) => under(action),
            ActionConstraint::In(actions) => {
                let sum = actions.iter().map(under).fold(Taken::default(), Taken::and);
                Taken {
                    requests: sum.requests.min(self.all.requests),
                    search: sum.search.min(self.all.search),
                    compare: sum.compare.min(self.all.compare),
                    actions: sum.actions,
                }
            }
        }
    }

    /// The checks `policy` takes when it fits the schema, and those its mistakes may take.
    fn count(&self, policy: &Policy) -> Result<(u64, u64), String> {
        let length = policy.to_string().len();
        if length > MAX_BYTES_OF_ONE {
            return Err(format!(
                "it has {length} bytes with its comments, more than {MAX_BYTES_OF_ONE}: put a \
                 long list into an attribute of the tool or the user (a `permit` can be split \
                 into more policies, a `forbid` with `unless` cannot)"
            ));
        }
        let read = Read::of(policy)?;
        if read.longest_name > MAX_NAME_BYTES {
            return Err(format!(
                "it names an attribute of {} bytes, more than {MAX_NAME_BYTES}",
                read.longest_name
            ));
        }
        if read.longest_path > MAX_PATH {
            return Err(format!(
                "it has a `has` with a path of {} names, more than {MAX_PATH}",
                read.longest_path
            ));
        }
        let mut choices = 0u64;
        // The actions in the condition: those of the scope are in the literals too.
        let mut grouped = 0u64;
        for uid in policy.entity_literals() {
            let kind = uid.type_name();
            if kind.basename() == "Action" {
                let Some(of) = self.of.get(&uid) else {
                    return Err(format!(
                        "the schema has no action `{:.200}`",
                        uid.to_string()
                    ));
                };
                grouped = grouped.saturating_add(of.actions);
            } else {
                self.known(&kind.to_string())?;
                choices += self.choices.get(&kind.to_string()).copied().unwrap_or(0);
            }
        }
        for kind in &read.types {
            self.known(kind)?;
        }
        let scope = policy.action_constraint();
        let taken = self.taken_by(&scope);
        let listed = match &scope {
            ActionConstraint::In(actions) => actions.len() as u64,
            ActionConstraint::Any | ActionConstraint::Eq(_) => 0,
        };
        let principal = match policy.principal_constraint() {
            PrincipalConstraint::In(uid) => self.in_scope(None, &self.principals, &uid),
            PrincipalConstraint::IsIn(kind, uid) => {
                self.in_scope(Some(&kind.to_string()), &self.principals, &uid)
            }
            _ => 0,
        };
        let resource = match policy.resource_constraint() {
            ResourceConstraint::In(uid) => self.in_scope(None, &self.resources, &uid),
            ResourceConstraint::IsIn(kind, uid) => {
                self.in_scope(Some(&kind.to_string()), &self.resources, &uid)
            }
            _ => 0,
        };
        let each = listed.div_ceil(LISTED_PER_CHECK) + taken.actions / GROUPED_PER_CHECK;
        // Rounded for all requests together: a few types for each of them are many.
        let gone_over = (self.all.requests).saturating_mul(principal.saturating_add(resource));
        // `action` can be a group too.
        let action = match &scope {
            ActionConstraint::Any => self.largest,
            ActionConstraint::Eq(_) | ActionConstraint::In(_) => self.largest.min(taken.actions),
        };
        let listed = read.actions.saturating_mul(action) / GROUPED_PER_CHECK;
        let body = (length as u64 / BYTES_PER_CHECK)
            .saturating_add(read.repeated / REPEATED_PER_CHECK)
            .saturating_add(listed)
            .saturating_add(read.within.saturating_mul(self.within))
            .saturating_add(grouped.saturating_sub(taken.actions) / GROUPED_PER_CHECK)
            .saturating_add(read.known());
        let fits = self
            .all
            .requests
            .saturating_mul(each)
            .saturating_add(gone_over / DECLARED_PER_CHECK)
            .saturating_add(self.all.requests.div_ceil(PASSED_PER_CHECK))
            .saturating_add(taken.requests.saturating_mul(body))
            .saturating_add(taken.compare.saturating_mul(read.compared))
            .saturating_add(self.of_a_policy);
        let places = read.used + read.accessed.len() as u64;
        let mut mistakes = (taken.requests)
            .saturating_mul((places * MISTAKE + read.operators).saturating_add(read.kept))
            .saturating_add(taken.compare.saturating_mul(read.whole))
            .saturating_add(choices / CHOICES_PER_CHECK);
        // The record can be one of the policy's own too.
        let own = taken
            .requests
            .saturating_mul(read.keys.div_ceil(SEARCHED_PER_CHECK));
        let search = taken.search.saturating_add(own);
        for name in &read.accessed {
            let search = search.saturating_mul(1 + *name as u64 / BYTES_PER_CHECK);
            mistakes = mistakes.saturating_add(search);
        }
        Ok((fits, mistakes))
    }

    #[cfg(test)]
    fn of(&self, action: &str) -> Taken {
        self.of[&format!("Action::{action:?}").parse().unwrap()]
    }

    fn known(&self, kind: &str) -> Result<(), String> {
        if self.types.contains(kind) || kind.rsplit("::").next() == Some("Action") {
            return Ok(());
        }
        Err(format!("the schema has no entity type `{kind:.200}`"))
    }

    /// Refuse `policies` when they take more checks than the bound, or one of them alone does
    /// with what its mistakes may take.
    fn check(&self, policies: &PolicySet) -> Result<(), String> {
        let max = self.max;
        let ids = policies.policies().map(Policy::id);
        for id in ids.chain(policies.templates().map(Template::id)) {
            let id: &str = id.as_ref();
            if id.len() > MAX_ID_BYTES {
                return Err(format!(
                    "the id of a policy has {} bytes, more than {MAX_ID_BYTES}: `{id:.50}`...",
                    id.len()
                ));
            }
        }
        if let Some(template) = policies.templates().next() {
            return Err(format!(
                "`{}` is a template (`?principal`, `?resource`), which is not taken here",
                template.id()
            ));
        }
        let mut all = 0u64;
        for policy in policies.policies() {
            let of = |e: String| format!("[{}] {e}", policy.id());
            let (fits, mistakes) = self.count(policy).map_err(of)?;
            all = all.saturating_add(fits);
            let alone = fits.saturating_add(mistakes);
            if alone > max {
                return Err(of(format!(
                    "this policy alone may take {alone} checks, above max_policy_checks ({max}): \
                     its scope lists many actions, or its condition is long or reads many \
                     attributes for the requests that its scope takes"
                )));
            }
        }
        if all > max {
            return Err(format!(
                "the policies take {all} checks, above max_policy_checks ({max}): a policy takes \
                 one for every {DECLARED_FOR_A_POLICY} actions and entity types of the schema, one \
                 for every {PASSED_PER_CHECK} requests it describes (an action with a type of \
                 principal and a type of resource) and, where its scope takes the action, one \
                 more for every {BYTES_PER_CHECK} bytes of it"
            ));
        }
        Ok(())
    }
}

/// What an entity of each type in `all` can be in, by `can_be_in`.
fn in_all<'a>(
    can_be_in: &BTreeMap<String, BTreeSet<String>>,
    all: impl Iterator<Item = &'a EntityTypeName>,
) -> BTreeSet<String> {
    let all: BTreeSet<String> = all.map(ToString::to_string).collect();
    let mut each = all.iter().filter_map(|kind| can_be_in.get(kind));
    let first = each.next().cloned().unwrap_or_default();
    each.fold(first, |held, of| held.intersection(of).cloned().collect())
}

/// Validate `policies` against `schema`, in strict mode. With a bound they are counted first,
/// and validated one by one up to the first with a mistake: the last result is that one's.
///
/// # Errors
///
/// When the count is above the bound, and when a policy names an action or an entity type that
/// the schema does not have.
pub(crate) fn validate(
    policies: &PolicySet,
    schema: &Schema,
    bound: Option<&Bound>,
) -> Result<Vec<ValidationResult>, String> {
    let Some(bound) = bound else {
        let result = Validator::new(schema.clone()).validate(policies, ValidationMode::Strict);
        return Ok(vec![result]);
    };
    bound.check(policies)?;
    let validator = Validator::new(schema.clone());
    let mut results = Vec::new();
    for policy in policies.policies() {
        let one = PolicySet::from_policies([policy.clone()]).map_err(|e| e.to_string())?;
        let result = validator.validate(&one, ValidationMode::Strict);
        let passed = result.validation_passed();
        if !passed || result.validation_warnings().next().is_some() {
            results.push(result);
        }
        if !passed {
            break;
        }
    }
    Ok(results)
}

/// How many mistakes, and how many warnings, are told: with a bound the first [`TOLD`].
pub(crate) fn told(bound: Option<&Bound>) -> usize {
    bound.map_or(usize::MAX, |_| TOLD)
}

/// `message`, with a bound its first [`MAX_TOLD_BYTES`]. The rest is not made.
pub(crate) fn message(message: &impl Display, bound: Option<&Bound>) -> String {
    cut(message, bound.map_or(usize::MAX, |_| MAX_TOLD_BYTES))
}

/// The first [`MAX_TOLD_BYTES`] of `message`, for a file that is always bounded: the guard.
pub(crate) fn short(message: &impl Display) -> String {
    cut(message, MAX_TOLD_BYTES)
}

fn cut(message: &impl Display, bytes: usize) -> String {
    let mut short = Short {
        text: String::new(),
        left: bytes,
    };
    if write!(short, "{message}").is_err() {
        short.text.push_str("...");
    }
    short.text
}

/// A text that takes no more than `left` bytes.
struct Short {
    text: String,
    left: usize,
}

impl std::fmt::Write for Short {
    fn write_str(&mut self, more: &str) -> std::fmt::Result {
        if more.len() <= self.left {
            self.left -= more.len();
            self.text.push_str(more);
            return Ok(());
        }
        let mut end = self.left;
        while !more.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&more[..end]);
        self.left = 0;
        Err(std::fmt::Error)
    }
}

/// The first of `messages` ([`told`]), each after the id of its policy, and how many more there
/// are.
fn first<M: Display>(
    bound: Option<&Bound>,
    mut messages: impl Iterator<Item = M>,
    id: impl Fn(&M) -> &PolicyId,
) -> Vec<String> {
    let mut first: Vec<String> = messages
        .by_ref()
        .take(told(bound))
        .map(|m| format!("[{}] {}", id(&m), message(&m, bound)))
        .collect();
    let more = messages.count();
    if more > 0 {
        first.push(format!("and {more} more"));
    }
    first
}

/// The first of `messages` ([`told`]), joined, and how many more there are.
pub(crate) fn joined(messages: impl Iterator<Item = String>, bound: Option<&Bound>) -> String {
    match bound {
        Some(_) => short_list(messages),
        None => messages.collect::<Vec<_>>().join("; "),
    }
}

/// The first [`TOLD`] of `messages`, each [`short`], joined, and how many more there are.
pub(crate) fn short_list(mut messages: impl Iterator<Item = String>) -> String {
    let first = messages.by_ref().take(TOLD);
    let mut first: Vec<String> = first.map(|m| short(&m)).collect();
    let more = messages.count();
    if more > 0 {
        first.push(format!("and {more} more"));
    }
    first.join("; ")
}

/// The mistakes in `results`, joined; `None` when there are none.
pub(crate) fn mistakes(results: &[ValidationResult], bound: Option<&Bound>) -> Option<String> {
    let all = results.iter().flat_map(|of| of.validation_errors());
    let messages = first(bound, all, |e| e.policy_id());
    (!messages.is_empty()).then(|| messages.join("; "))
}

/// The warnings in `results`.
pub(crate) fn warnings(results: &[ValidationResult], bound: Option<&Bound>) -> Vec<String> {
    let all = results.iter().flat_map(|of| of.validation_warnings());
    first(bound, all, |w| w.policy_id())
}

/// What a schema's JSON form says of the names in it.
struct Names {
    /// What a search in the largest record of an entity type or a common type costs.
    shared: u64,
    /// The attributes of the largest entity type (or of its tags), with those of the records
    /// inside.
    attributes: u64,
    /// Both for the context of each action, by the action's type and name.
    contexts: BTreeMap<(String, String), (u64, u64)>,
    choices: BTreeMap<String, u64>,
}

impl Names {
    fn of(json: &Value) -> Self {
        let mut names = Self {
            shared: 0,
            attributes: 0,
            contexts: BTreeMap::new(),
            choices: BTreeMap::new(),
        };
        let common = Common::of(json);
        for (space, of) in json.as_object().into_iter().flatten() {
            let part = |part: &str| {
                of.get(part)
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
            };
            for (name, v) in part("entityTypes") {
                for of in [v.get("shape"), v.get("tags")].into_iter().flatten() {
                    names.shared = names.shared.max(largest_record(of));
                    names.attributes = names.attributes.max(common.attributes(space, of));
                }
                if let Some(choices) = v.get("enum").and_then(Value::as_array) {
                    let name = full(space, name);
                    names.choices.insert(name, choices.len() as u64);
                }
            }
            for (_, v) in part("commonTypes") {
                names.shared = names.shared.max(largest_record(v));
            }
            for (name, v) in part("actions") {
                let context = v.pointer("/appliesTo/context");
                let of = |of| (largest_record(of), common.attributes(space, of));
                let context = context.map_or((0, 0), of);
                let kind = full(space, "Action");
                names.contexts.insert((kind, name.clone()), context);
            }
        }
        names
    }

    /// What the search for the name of an attribute costs in a request with `action`.
    fn search(&self, action: &EntityUid) -> u64 {
        self.context(action).0.max(self.shared) / SEARCHED_PER_CHECK
    }

    /// What it costs to compare two values of the widest type in a request with `action`.
    fn compare(&self, action: &EntityUid) -> u64 {
        self.context(action).1.max(self.attributes) / COMPARED_PER_CHECK
    }

    fn context(&self, action: &EntityUid) -> (u64, u64) {
        let id: &str = action.id().unescaped();
        let key = (action.type_name().to_string(), id.to_owned());
        self.contexts.get(&key).copied().unwrap_or_default()
    }
}

/// The common types of a schema, to count the attributes of a type with them put in: Cedar
/// compares two types through every record inside.
struct Common(BTreeMap<String, u64>);

/// The attributes of a type, and the common types it names.
#[derive(Default)]
struct Attributes {
    own: u64,
    named: Vec<String>,
}

impl Attributes {
    /// Read `of`, a type in the JSON form of a schema: at most as deep as a schema may be.
    fn read(&mut self, of: &Value) {
        for v in of
            .get("attributes")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            self.own += 1;
            self.read(v.1);
        }
        if let Some(element) = of.get("element") {
            self.read(element);
        }
        // `{"type": "Name"}` or `{"type": "EntityOrCommon", "name": "Name"}`.
        let name = of.get("name").or_else(|| of.get("type"));
        self.named
            .extend(name.and_then(Value::as_str).map(String::from));
    }
}

impl Common {
    /// Without recursion over the names: a type can name another, and so on, very many times. A
    /// schema that loads has no type that names itself.
    fn of(json: &Value) -> Self {
        let mut types: BTreeMap<String, Attributes> = BTreeMap::new();
        for (space, of) in json.as_object().into_iter().flatten() {
            let all = of.get("commonTypes").and_then(Value::as_object);
            for (name, v) in all.into_iter().flatten() {
                let mut attributes = Attributes::default();
                attributes.read(v);
                types.insert(full(space, name), attributes);
            }
        }
        let mut counted = Self(BTreeMap::new());
        for name in types.keys() {
            let mut waiting = vec![name];
            while let Some(&name) = waiting.last() {
                if counted.0.contains_key(name) {
                    waiting.pop();
                    continue;
                }
                let space = name.rsplit_once("::").map_or("", |(space, _)| space);
                let of = &types[name];
                let before = waiting.len();
                for used in &of.named {
                    let used = named_type(&types, space, used);
                    waiting.extend(used.filter(|used| !counted.0.contains_key(*used)));
                }
                if waiting.len() == before {
                    let all = counted.with(space, of);
                    counted.0.insert(name.clone(), all);
                    waiting.pop();
                }
            }
        }
        counted
    }

    /// The attributes of `of`, a type of the namespace `space`.
    fn attributes(&self, space: &str, of: &Value) -> u64 {
        let mut attributes = Attributes::default();
        attributes.read(of);
        self.with(space, &attributes)
    }

    fn with(&self, space: &str, of: &Attributes) -> u64 {
        let named = of.named.iter();
        let named = named.filter_map(|name| named_type(&self.0, space, name));
        named.fold(of.own, |all, name| all.saturating_add(self.0[name]))
    }
}

/// The bytes of the names of the record in `of`, a type in the JSON form of a schema, that has
/// the most, with [`NAME`] for each.
fn largest_record(of: &Value) -> u64 {
    let attributes = of.get("attributes").and_then(Value::as_object);
    let own = attributes.map_or(0, |of| of.keys().map(|name| name.len() as u64 + NAME).sum());
    let inner = attributes.into_iter().flat_map(|of| of.values());
    let inner = inner.chain(of.get("element")).map(largest_record);
    inner.fold(own, u64::max)
}

/// Where an expression stands.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// An attribute of it is read or tested.
    Left,
    /// Its type is compared with that of another: the elements of a set, the branches of an
    /// `if`, the sides of `==` and `contains`.
    Compared,
    /// The same, to the right of an `in`: Cedar puts all actions of the groups in one list.
    Within,
    Other,
}

/// How large an expression is.
#[derive(Clone, Copy, Default)]
struct Size {
    /// The operators, variables and values in it, with what a long text is more.
    parts: u64,
    /// The same with the larger branch of each `if` twice. Where a test is always true or always
    /// false, Cedar puts the branch it takes in the place of both, and a mistake that keeps the
    /// expression goes over each of them.
    tree: u64,
    /// The most levels of sets in it.
    sets: u64,
}

impl Size {
    fn of(parts: u64) -> Self {
        Self {
            parts,
            tree: parts,
            sets: 0,
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            parts: self.parts.saturating_add(other.parts),
            tree: self.tree.saturating_add(other.tree),
            sets: self.sets.max(other.sets),
        }
    }
}

/// What a policy says beside the entities it names.
#[derive(Default)]
struct Read {
    /// The bytes of each name of an attribute that is read (`x.name`).
    accessed: Vec<usize>,
    /// The bytes of the longest name of an attribute: read, tested or in a record.
    longest_name: usize,
    /// The names in the longest path of a `has`.
    longest_path: usize,
    /// The bytes of the names in its records, with [`NAME`] for each.
    keys: u64,
    /// How many times a tag is read, or a variable is used for another thing than `x.name`:
    /// its type can be another for each request, and so can a mistake.
    used: u64,
    /// How many times a value that can be a record is used for another thing than `x.name`,
    /// and how many of them Cedar compares with another.
    whole: u64,
    compared: u64,
    /// How many `in` its conditions have.
    within: u64,
    /// How many times `action` is to the right of an `in`.
    actions: u64,
    /// How many operators, sets and records: each can have a mistake.
    operators: u64,
    /// The parts that are read once more than they are written: `x` in `x is T in y`.
    repeated: u64,
    /// What a mistake keeps of the elements of a set, and of the name of a tag.
    kept: u64,
    /// The levels of sets, added up for each set.
    levels: u64,
    /// What `has` and `hasTag` tell, in copies of a small one.
    tests: u64,
    /// How many times what they tell is copied: at each `&&`, `||` and `if`, and for each name
    /// in the path of a `has`.
    copied: u64,
    /// The parts of what an attribute is read from, for all that are read.
    read_from: u64,
    /// The entity types after `is`.
    types: Vec<String>,
}

impl Read {
    fn of(policy: &Policy) -> Result<Self, String> {
        let json = policy.to_json().map_err(|e| e.to_string())?;
        let mut read = Self::default();
        for scope in ["principal", "resource"] {
            let kind = json.get(scope).and_then(|of| of.get("entity_type"));
            read.types
                .extend(kind.and_then(Value::as_str).map(String::from));
        }
        let conditions = json.get("conditions").and_then(Value::as_array);
        for of in conditions.into_iter().flatten() {
            if let Some(body) = of.get("body") {
                // Conditions are joined with `&&`.
                read.copied += 1;
                read.expression(body, Place::Other);
            }
        }
        Ok(read)
    }

    /// The checks for what `has` and `hasTag` tell.
    fn known(&self) -> u64 {
        let copies = self.tests.saturating_mul(self.copied) / COPIES_PER_CHECK;
        let halved = u64::from(u64::BITS - self.tests.leading_zeros());
        copies
            .saturating_add(self.read_from.saturating_mul(halved) / LOOKED_AT_PER_CHECK)
            .saturating_add(self.levels / LEVELS_PER_CHECK)
    }

    fn name(&mut self, name: &str) {
        self.longest_name = self.longest_name.max(name.len());
    }

    /// A `has` or `hasTag` of something with this many parts.
    fn test(&mut self, parts: u64) {
        self.tests += 1 + parts / PARTS_PER_COPY;
    }

    /// A value that can be a record.
    fn whole(&mut self, place: Place) {
        self.whole += u64::from(place != Place::Left);
        self.compared += u64::from(matches!(place, Place::Compared | Place::Within));
    }

    /// Read `of`, an expression in the JSON form of a policy: an operator with its operands.
    fn expression(&mut self, of: &Value, place: Place) -> Size {
        let mut size = Size::default();
        for (operator, operands) in of.as_object().into_iter().flatten() {
            size = size.and(self.operator(operator, operands, place));
            size = size.and(Size::of(1));
        }
        size
    }

    /// The size of the operands.
    fn operator(&mut self, operator: &str, operands: &Value, place: Place) -> Size {
        match operator {
            "Var" => {
                self.used += u64::from(place != Place::Left);
                self.actions += u64::from(place == Place::Within && operands == "action");
                if operands == "context" {
                    self.whole(place);
                }
                return Size::default();
            }
            "Value" => {
                let entity = operands.pointer("/__entity/id");
                let text = entity.unwrap_or(operands).as_str().map_or(0, str::len);
                let parts = text as u64 / TEXT_PER_PART;
                return Size::of(parts);
            }
            "Slot" => return Size::default(),
            _ => self.operators += 1,
        }
        // The elements of a set, the branches of an `if`.
        let inner = match place {
            Place::Within => Place::Within,
            Place::Left | Place::Compared | Place::Other => Place::Compared,
        };
        if operator == "Record" {
            // The keys are names, not operands.
            let mut size = Size::default();
            self.kept += 2;
            for (name, value) in operands.as_object().into_iter().flatten() {
                self.name(name);
                self.keys += name.len() as u64 + NAME;
                size = size.and(self.expression(value, place));
            }
            return size;
        }
        let text = |key: &str| operands.get(key).and_then(Value::as_str);
        let place_of = |key: &str| match (operator, key) {
            ("." | "has", "left") => Place::Left,
            ("if-then-else", "then" | "else") => inner,
            ("in", "right") | ("is", "in") => Place::Within,
            // A literal is no record, and nothing wide is compared with it.
            ("==" | "!=" | "contains" | "containsAll" | "containsAny", _)
                if !["left", "right"]
                    .iter()
                    .any(|side| operands[side].get("Value").is_some()) =>
            {
                Place::Compared
            }
            _ => Place::Other,
        };
        let mut size = Size::default();
        let (mut tag, mut branch) = (0u64, 0u64);
        match operands {
            // The elements of a set, or what a function is called with.
            Value::Array(all) => {
                for of in all {
                    size = size.and(self.expression(of, inner));
                }
            }
            Value::Object(all) => {
                for (key, of) in all {
                    let own = self.expression(of, place_of(key));
                    match key.as_str() {
                        "right" => tag = own.tree,
                        "then" | "else" => {
                            size.tree = size.tree.saturating_add(own.tree.max(branch) - branch);
                            branch = branch.max(own.tree);
                        }
                        _ => {}
                    }
                    size = size.and(own);
                    if operator == "is" && key == "left" && operands.get("in").is_some() {
                        // `x is T in y` is `x is T && x in y`.
                        let again = self.expression(of, place_of(key));
                        self.repeated = self.repeated.saturating_add(again.parts);
                        size = size.and(again);
                    }
                }
            }
            _ => {}
        }
        match operator {
            "Set" => {
                self.kept += 2 * operands.as_array().map_or(0, Vec::len) as u64;
                size.sets += 1;
                self.levels += size.sets;
            }
            "." => {
                let name = text("attr").unwrap_or_default();
                self.name(name);
                self.accessed.push(name.len());
                self.whole(place);
                self.read_from += size.parts;
            }
            "has" => {
                let path = operands.get("attr").and_then(Value::as_array);
                let path: Vec<&str> = match path {
                    Some(path) => path.iter().filter_map(Value::as_str).collect(),
                    None => text("attr").into_iter().collect(),
                };
                self.longest_path = self.longest_path.max(path.len());
                for (name, before) in path.iter().zip(0u64..) {
                    self.name(name);
                    self.test(size.parts + before);
                }
                self.copied += (path.len() as u64).saturating_sub(1);
            }
            "getTag" | "hasTag" => {
                self.used += 1;
                self.kept = self.kept.saturating_add(tag.saturating_mul(2));
                // The type of the tags is read as a whole.
                self.whole(Place::Compared);
                if operator == "hasTag" {
                    self.test(size.parts);
                }
            }
            "&&" | "||" | "if-then-else" => self.copied += 1,
            "in" => self.within += 1,
            "is" => {
                let within = u64::from(operands.get("in").is_some());
                self.within += within;
                self.copied += within;
                self.types.extend(text("entity_type").map(String::from));
            }
            "like" => {
                let pattern = operands.get("pattern").and_then(Value::as_array);
                let pattern = pattern.into_iter().flatten().map(|of| {
                    let literal = of.get("Literal").and_then(Value::as_str);
                    literal.map_or(1, str::len) as u64
                });
                size = size.and(Size::of(pattern.sum::<u64>() / PATTERN_PER_PART));
            }
            _ => {}
        }
        // What the type of another operator is has no set of the operands in it.
        if !matches!(operator, "Set" | "if-then-else") {
            size.sets = 0;
        }
        size
    }
}

#[cfg(test)]
mod tests {
    use cedar_policy::PolicySet;

    use super::Bound;
    use crate::{
        lint_with_options, Guard, LintOptions, PolicyEngine, PolicyEngineBuilder, PolicyError,
        ToolAttrs, ToolCatalog, DEFAULT_SCHEMA,
    };

    const TOOLS: usize = 20;

    /// An engine for [`TOOLS`] tools with a schema that also has two actions in a group, one
    /// of them for two types of principal.
    fn builder(policies: &str, max: Option<u64>) -> PolicyEngineBuilder {
        let mut catalog = ToolCatalog::new();
        for i in 0..TOOLS {
            catalog.insert("s", format!("t{i}"), ToolAttrs::new());
        }
        let own = "action all; action one, two in [all] appliesTo \
                   { principal: [User, Agent], resource: Tool };";
        PolicyEngineBuilder::new()
            .with_catalog(catalog)
            .with_schema_str(&format!("{DEFAULT_SCHEMA}\n{own}"))
            .with_policies_str(policies)
            .with_max_policy_checks(max)
    }

    fn schema() -> cedar_policy::Schema {
        crate::nesting::parse_schema(&builder("", None).schema_text())
            .unwrap()
            .0
    }

    fn bound_of(schema_text: &str) -> Bound {
        let (schema, json) = crate::nesting::parse_schema(schema_text).unwrap();
        Bound::new(0, &schema, &json).unwrap()
    }

    /// The checks of all policies, and the most that the mistakes of one may take.
    fn both(bound: &Bound, policies: &str) -> (u64, u64) {
        crate::nesting::on_a_large_stack(|| both_on_this_stack(bound, policies))
    }

    fn both_on_this_stack(bound: &Bound, policies: &str) -> (u64, u64) {
        let set: PolicySet = policies.parse().unwrap();
        let of = |p| bound.count(p).unwrap();
        let counts = set.policies().map(of);
        counts.fold((0, 0), |(all, most), (fits, mistakes)| {
            (all + fits, most.max(mistakes))
        })
    }

    fn count(policies: &str) -> u64 {
        both(&bound_of(&builder("", None).schema_text()), policies).0
    }

    /// What each policy counts once with the schema above.
    fn once() -> u64 {
        bound_of(&builder("", None).schema_text()).of_a_policy
    }

    /// The requests of the schema above: the built-in actions', the tools' and the group's.
    fn requests() -> u64 {
        let all = schema().request_envs().count() as u64;
        assert!(
            (TOOLS as u64 + 4..TOOLS as u64 + 10).contains(&all),
            "{all}"
        );
        all
    }

    fn too_many(built: Result<PolicyEngine, PolicyError>, checks: u64, max: u64) {
        let e = built.expect_err("too many checks").to_string();
        let what = format!("take {checks} checks, above max_policy_checks ({max})");
        assert!(e.contains(&what), "{e}");
    }

    /// `n` policies whose scope takes one tool.
    fn of_one_tool(n: usize) -> String {
        "permit(principal, action == Action::\"s/t1\", resource);\n".repeat(n)
    }

    #[test]
    fn a_policy_counts_for_each_request_and_its_length_where_its_scope_takes_it() {
        let all = requests();
        // The tools, the other actions and the entity types.
        assert_eq!(once(), 5);
        // Each scope with 400 bytes behind it, and the requests it takes.
        for (scope, taken) in [
            ("action", all),
            ("action == Action::\"s/t1\"", 1),
            ("action == Action::\"one\"", 2),
            ("action == Action::\"all\"", 4),
            ("action in Action::\"all\"", 4),
            ("action in [Action::\"s/t1\", Action::\"one\"]", 3),
            ("action in [Action::\"all\", Action::\"s/t2\"]", 5),
        ] {
            for start in ["permit(principal,", "forbid(principal is Agent,"] {
                let more = "true || ".repeat(50);
                let text = format!("{start} {scope}, resource) when {{ {more} true }};");
                let length = text.len() as u64 / super::BYTES_PER_CHECK;
                // A list is read for each request.
                let list = if scope.contains(" in ") { all } else { 0 };
                let checks = all.div_ceil(2) + list + taken * length + once();
                assert_eq!(count(&text), checks, "{text:.80}");
            }
        }
        // Many are the sum, and never more requests than there are.
        let one = count(&of_one_tool(1));
        assert_eq!(count(&of_one_tool(7)), 7 * one);
        let twice = format!(
            "permit(principal, action in [{}], resource);",
            ["Action::\"all\""; 300].join(",")
        );
        let length = twice.len() as u64 / super::BYTES_PER_CHECK;
        // A list of 300 is 150 checks for each request, and the 900 actions in it are 9.
        let checks = all.div_ceil(2) + all * (150 + 9 + length) + once();
        assert_eq!(count(&twice), checks);
        // An odd list is as one more.
        let three = "permit(principal, action in [Action::\"one\", Action::\"two\", Action::\"s/t1\"], resource);";
        let length = three.len() as u64 / super::BYTES_PER_CHECK;
        assert_eq!(
            count(three),
            all.div_ceil(2) + all * 2 + 5 * length + once()
        );
        assert_eq!(count(""), 0);
    }

    /// The bound holds when an engine is built, at a reload and in the lint, for the count and
    /// not one more.
    #[test]
    fn policies_above_the_bound_are_refused_before_they_are_validated() {
        let text = of_one_tool(10);
        let checks = count(&text);
        builder(&text, None).build().unwrap();
        let engine = builder(&text, Some(checks)).build().unwrap();
        assert_eq!(engine.max_policy_checks(), Some(checks));
        too_many(builder(&text, Some(checks - 1)).build(), checks, checks - 1);

        let more = of_one_tool(11);
        let again = engine.with_policies_reloaded(&text).unwrap();
        too_many(again.with_policies_reloaded(&more), count(&more), checks);

        // Refused before: a mistake is not told.
        let wrong = format!("{more}permit(principal, action, resource) when {{ 1 }};");
        let e = engine
            .with_policies_reloaded(&wrong)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("max_policy_checks") && !e.contains("expected"),
            "{e}"
        );

        let lint = |max| {
            let options = LintOptions {
                max_policy_checks: max,
                ..LintOptions::default()
            };
            lint_with_options(&more, engine.schema_text(), options)
        };
        assert!(!lint(None).has_errors() && !lint(Some(count(&more))).has_errors());
        let report = lint(Some(checks));
        assert_eq!(report.error_count(), 1, "{report:?}");
        let issue = report.issues.last().unwrap();
        assert_eq!(issue.stage, "validate");
        assert!(issue.message.contains("max_policy_checks"), "{issue:?}");
    }

    /// `<of>0, <of>1, ..`
    fn list(n: usize, of: &str) -> String {
        let all: Vec<String> = (0..n).map(|i| format!("{of}{i}")).collect();
        all.join(", ")
    }

    /// The bound with the default schema and `own`.
    fn schema_with(own: &str) -> Bound {
        bound_of(&format!(
            "{DEFAULT_SCHEMA}\ntype UserAttributes = {{}};\n{own}"
        ))
    }

    /// What Cedar does not take in the time of its length counts more.
    #[test]
    fn what_costs_more_than_its_length_counts_more() {
        let of = "appliesTo { principal: Agent, resource: Tool, context: ";
        // 1,000 actions in a group that has no request of its own, and one with a request.
        let groups = schema_with(&format!(
            "action g; action {} in g; action x {of} {{ a: Long }} }};",
            list(1_000, "m")
        ));
        let requests = 1;
        let twice = "action in [Action::\"g\", Action::\"g\"]";
        let (scope, _) = both(&groups, &format!("permit(principal, {twice}, resource);"));
        // The actions (two of them, and the 1,000) and the five entity types, once.
        let once = (1_002 + 5) / super::DECLARED_FOR_A_POLICY;
        assert_eq!(groups.of_a_policy, once);
        assert_eq!(scope, requests * (1 + 1 + 20) + once);
        let body = |condition: &str| {
            let text = format!(
                "permit(principal, action == Action::\"x\", resource) when {{ {condition} }};"
            );
            let (all, mistakes) = both(&groups, &text);
            (
                all - once - 1 - text.len() as u64 / super::BYTES_PER_CHECK,
                mistakes,
            )
        };
        // An `in`: 1,002 actions, 1,000 pairs and four types, and the actions in the list.
        assert_eq!(body("true"), (0, 0));
        assert_eq!(body("User::\"a\" in Server::\"b\""), (8, 1));
        // The set can be kept in a mistake: two for each of its two elements.
        assert_eq!(body(twice), (8 + 20, 10 + 2 + 4));
        assert_eq!(body("principal is Agent in User::\"a\""), (8, 2 * 10 + 1));
        let (all, _) = both(
            &groups,
            "permit(principal in User::\"a\", action, resource is Tool in Server::\"b\");",
        );
        // An agent can be in a user and a tool in a server, so these ask for no search.
        assert_eq!(all, once + 1 + 79 / 20);
        // A mistake: ten for each place it can be at, one for each operator, set and record,
        // and the search for the name.
        assert_eq!(body("[!true, 1 + 2 < -3] == []").1, 6 + 4);
        assert_eq!(
            body("context.a == context.b").1,
            2 * (10 + groups.of("x").search) + 3
        );
        assert_eq!(body("context == principal").1, 20 + 1);
        assert_eq!(
            body("{ \"in\": 1, \"is\": 2 } == {\".\": context.a}").1,
            // The search is in the policy's records too: 5 bytes in three names.
            10 + groups.of("x").search + (5 + 3 * 12_u64).div_ceil(25) + 4 + 4
        );
        // A tag is one of the places, and so is what has it.
        assert_eq!(body("principal.getTag(\"a\") == 1").1, 2 * 10 + 2 + 2);
        assert_eq!(body("principal.hasTag(\"a\")").1, 2 * 10 + 1 + 2);
        let wide = schema_with(&format!(
            "action x {of} {{ {}: Long }} }}; type T = Set<{{ {}: Long }}>;",
            list(100, "name").replace(',', ": Long,"),
            list(1_000, "name").replace(',', ": Long,"),
        ));
        assert_eq!(wide.of("x").search, (1_000 * (4 + 12) + 2_890) / 25);
        let long = |n: usize| {
            let name = "q".repeat(n);
            let text = format!(
                "permit(principal, action == Action::\"x\", resource) when {{ context.{name} }};"
            );
            both(&wide, &text).1
        };
        // The context has 100 attributes: eight checks to say what it is.
        assert_eq!(long(1), 1 + 10 + 8 + wide.of("x").search);
        assert_eq!(long(1_000), 1 + 10 + 8 + 51 * wide.of("x").search);
        // An entity of an enumerated type.
        let choices = schema_with(&format!(
            "entity E enum [\"{}\"];",
            list(900, "").replace(", ", "\", \"")
        ));
        let text = "permit(principal, action, resource) when { [E::\"0\", E::\"x\"] == [] };";
        assert_eq!(
            both(&choices, text).1,
            200 + (3 + 4) * requests_of(&choices)
        );
    }

    /// `x is T in y` is `x is T && x in y`: what is in `x` counts twice, and four times when it
    /// has such a test around it.
    #[test]
    fn what_is_read_twice_counts_twice() {
        let bound = schema_with("action x appliesTo { principal: Agent, resource: Tool };");
        let inner = "(if principal.hasTag(\"a\") then principal else principal)";
        let mistakes = |condition: &str| {
            let scope = "principal, action == Action::\"x\", resource";
            both(&bound, &format!("permit({scope}) when {{ {condition} }};")).1
        };
        let of = |n: usize| {
            let mut test = inner.to_owned();
            for _ in 0..n {
                test = format!("(if {test} is Agent in User::\"a\" then principal else principal)");
            }
            mistakes(&format!("{test} == principal"))
        };
        // What one more test around it has of its own: two times `principal`, `is` and `if`.
        let own = 2 * 10 + 2;
        assert_eq!(of(1), 10 + 1 + own + 2 * (of(0) - 11));
        assert_eq!(of(3), 10 + 1 + own * (1 + 2 + 4) + 8 * (of(0) - 11));
        // The length counts once more as well.
        let long = format!("[{}]", vec!["1"; 400].join(","));
        let test = format!("(if {long} == [1] then principal else principal)");
        let checks = |more: &str| condition(&bound, &format!("{test} is Agent{more}"));
        assert_eq!(checks(" in User::\"a\"") - checks(""), 407 / 2);
    }

    /// `principal in x` in a scope costs a search only where no principal can be in `x`.
    #[test]
    fn an_in_of_a_scope_counts_where_it_cannot_hold() {
        let tools = 1_000;
        let own = "action a, b in g; action g; entity Owner; entity Robot in [Owner]; ";
        let bound = schema_with(&format!(
            "{own} action {} in g appliesTo {{ principal: [Agent, Robot], resource: Tool }};",
            list(tools, "t")
        ));
        let requests = 2 * tools as u64;
        // No request has the action `a`, so nothing in the policy counts but its scope.
        let of = |scope: &str| {
            let text = format!("permit({scope});");
            let plain = "permit(principal, action == Action::\"a\", resource);";
            both(&bound, &text).0 - both(&bound, plain).0
        };
        let with = |principal: &str, resource: &str| {
            of(&format!("{principal}, action == Action::\"a\", {resource}"))
        };
        assert_eq!(with("principal", "resource"), 0);
        // An agent can be in a user, and a robot cannot; a robot can be in an owner.
        assert_eq!(bound.declared, 1_003 + 6);
        let checks = |over: u64| requests * over / super::DECLARED_PER_CHECK;
        assert_eq!(
            with("principal is Agent in User::\"u\"", "resource"),
            checks(2)
        );
        assert_eq!(
            with("principal is Agent in Agent::\"u\"", "resource"),
            checks(1)
        );
        assert_eq!(
            with("principal is Robot in Owner::\"u\"", "resource"),
            checks(2)
        );
        // Nothing is said of robots in robots, and one is in itself.
        assert_eq!(
            with("principal is Robot in Robot::\"u\"", "resource"),
            checks(1)
        );
        let not = checks(bound.declared + 2);
        assert_eq!(with("principal is Robot in User::\"u\"", "resource"), not);
        assert_eq!(with("principal in User::\"u\"", "resource"), not);
        assert_eq!(with("principal", "resource in Server::\"s\""), checks(2));
        assert_eq!(
            with("principal", "resource is Tool in Server::\"s\""),
            checks(2)
        );
        assert_eq!(with("principal", "resource in User::\"s\""), not);
        let both = with("principal in User::\"u\"", "resource in User::\"s\"");
        assert_eq!(both, 2 * not);
        // Among the actions the groups are looked at too.
        let pairs = tools as u64 + 2;
        let action = with("principal in Action::\"g\"", "resource");
        assert_eq!(action, checks(bound.declared + pairs));
    }

    /// With few actions the pairs of one request are less than a check, and those of all requests
    /// are counted together. Actions of more than one namespace cost more for each pair.
    #[test]
    fn an_in_of_a_scope_counts_few_actions_for_all_requests() {
        let agents = "entity Owner; entity Robot in [Owner];";
        for (more, per_check) in [("", 250), ("namespace N { action x; }", 10)] {
            let bound = schema_with(&format!(
                "{agents} action a, g; action {} in g appliesTo {{ principal: [Agent, Robot], \
                 resource: Tool }}; {more}",
                list(100, "t")
            ));
            let of = |scope: &str| {
                let text = format!("permit({scope}, action == Action::\"a\", resource);");
                both(&bound, &text).0
            };
            let seen = of("principal in Action::\"g\"") - of("principal");
            let over = bound.declared + 100 * (super::DECLARED_PER_CHECK / per_check);
            assert_eq!(seen, 200 * over / super::DECLARED_PER_CHECK, "{more}");
            assert!(seen > 100, "{seen}");
        }
    }

    /// Where very many entity types can be in the type to the right, Cedar goes over them too.
    #[test]
    fn an_in_of_a_scope_counts_the_types_that_can_hold() {
        let types = format!("entity Group; entity {} in [Group];", list(750, "E"));
        let bound = schema_with(&format!(
            "{types} action g; action {} appliesTo {{ principal: E1, resource: Tool }};",
            list(100, "a")
        ));
        let of = |scope: &str| {
            let text = format!("permit({scope}, action == Action::\"g\", resource);");
            both(&bound, &text).0
        };
        // 750 types and the group itself, for 100 requests: 300.4 checks.
        assert_eq!(bound.below["Group"], 751);
        assert_eq!(of("principal in Group::\"g\"") - of("principal"), 300);
        assert_eq!(of("principal is E1 in Group::\"g\"") - of("principal"), 300);
        // One type is 100 for the requests together.
        assert_eq!(of("principal in E1::\"g\"") - of("principal"), 0);
        let not = "principal is Agent in Group::\"g\"";
        let over = 100 * (751 + bound.declared) / super::DECLARED_PER_CHECK;
        assert_eq!(of(not) - of("principal"), over);
    }

    /// The scope that the guide shows first, for each of 1,000 tools: it fits the default.
    #[test]
    fn a_policy_for_a_user_and_a_tool_counts_as_a_plain_one() {
        let actions = "appliesTo { principal: Agent, resource: Tool };";
        let bound = schema_with(&format!("action {} {actions}", list(1_000, "t")));
        let each = |principal: &str| {
            let text = format!("permit({principal}, action == Action::\"t1\", resource);");
            both(&bound, &text).0 - text.len() as u64 / super::BYTES_PER_CHECK
        };
        // An agent and a user can be in a user: two types for each of 1,000 requests.
        assert_eq!(each("principal in User::\"alice\""), each("principal") + 8);
        assert!(1_000 * each("principal in User::\"alice\"") < 1_000_000);
    }

    /// Shapes that are short and that Cedar unfolds are refused or taken at once, whatever is
    /// inside what. Each would need more memory than a machine has, if it were not.
    #[test]
    fn short_policies_that_unfold_end_at_once() {
        let nest = |start: &str, inner: &str, end: &str| {
            let n = 60;
            format!("{}{inner}{}", start.repeat(n), end.repeat(n))
        };
        let tag = |name: &str| format!("principal.getTag({name}) == 1");
        let test = "(if (if true then true else false) then ";
        for condition in [
            tag(&nest("(if true then ", "\"a\"", " else \"b\")")),
            tag(&nest("(if false then \"b\" else ", "\"a\"", ")")),
            tag(&nest(
                "(if principal is Agent then ",
                "\"a\"",
                " else \"b\")",
            )),
            tag(&nest(test, "\"a\"", " else \"b\")")),
            tag(&nest("(if 1 == 1 then ", "\"a\"", " else \"b\")")),
            nest(
                "(if ",
                "principal",
                " is Agent in User::\"a\" then principal else principal)",
            ) + " == principal",
            nest("(if ", "true", " has a.b.c then principal else principal)") + " == principal",
            nest("(if true then ", "principal", " else principal)") + " has a.b.c",
            nest("[", "1", "]") + " == [1]",
            nest("{ a: ", "1", " }") + " == {}",
        ] {
            let text = format!("permit(principal, action, resource) when {{ {condition} }};");
            let start = std::time::Instant::now();
            let schema = builder("", None).schema_text();
            let options = LintOptions {
                max_policy_checks: Some(5_000_000),
                ..LintOptions::default()
            };
            let _ = builder(&text, Some(5_000_000)).build();
            let _ = Guard::parse(&text.replace("permit", "forbid"));
            let _ = lint_with_options(&text, &schema, options);
            assert!(start.elapsed().as_secs() < 20, "{condition:.60}");
        }
    }

    fn requests_of(bound: &Bound) -> u64 {
        bound.all.requests
    }

    /// The checks of `condition` for one request with the action `x` of `bound`, beside those
    /// for its length.
    fn condition(bound: &Bound, condition: &str) -> u64 {
        let text = |condition: &str| {
            format!("permit(principal, action == Action::\"x\", resource) when {{ {condition} }};")
        };
        let length = |text: &str| text.len() as u64 / super::BYTES_PER_CHECK;
        let (with, without) = (text(condition), text("true"));
        let own = both(bound, &with).0 - length(&with);
        own - (both(bound, &without).0 - length(&without))
    }

    /// What `has` and `hasTag` tell is copied at each operator that joins, and looked at where
    /// an attribute is read.
    #[test]
    fn what_is_known_of_attributes_counts_with_what_joins_it() {
        let bound = schema_with("action x appliesTo { principal: Agent, resource: Tool };");
        let of = |text: &str| condition(&bound, text);
        let joined = |tests: usize, others: usize| {
            let test = "User::\"a\" has issuer";
            [vec![test; tests], vec!["true"; others]].concat()
        };
        assert_eq!(of(&joined(1, 60).join(" && ")), (60 + 1) / 10);
        assert_eq!(of(&joined(30, 30).join(" && ")), 30 * (59 + 1) / 10);
        assert_eq!(of(&joined(30, 30).join(" || ")), 30 * (59 + 1) / 10);
        assert_eq!(of(&joined(0, 60).join(" && ")), 0);
        let tags = vec!["principal.hasTag(\"a\")"; 40].join(" && ");
        assert_eq!(of(&tags), 40 * (39 + 1) / 10);
        let branches = vec!["(if principal has b then true else false)"; 20].join(" && ");
        assert_eq!(of(&branches), 20 * (20 + 19 + 1) / 10);
        // The names in a path are tests, and each after the first is joined to those before.
        assert_eq!(
            of("principal has a.b.c.d.e.f.g.h.i.j"),
            (10 + 5) * (9 + 1) / 10
        );
        // A test of a longer thing is more: 60 parts are ten copies.
        let long = format!("principal{} has b", ".a".repeat(60));
        let many = [long.as_str(); 10].join(" && ");
        assert_eq!(of(&many), read_from(10 * (60 * 61 / 2), 110) + 10 * 11);
        // Text in what is tested is compared too: 1,200 bytes are six parts, and a pattern of
        // 60 characters is.
        let text = "a".repeat(1_200);
        for test in [
            format!("User::\"{text}\" has issuer"),
            format!("principal.hasTag(\"{text}\")"),
            format!(
                "(if \"a\" like \"{}\" then principal else principal) has b",
                "*a".repeat(30)
            ),
        ] {
            let of = |test: &str| of(&[test; 10].join(" && "));
            let short = test.replace(&text, "a").replace(&"*a".repeat(30), "*");
            let copies = if test.contains("if ") { 10 + 10 } else { 10 };
            assert_eq!(of(&test) - of(&short), 10 * copies / 10, "{test:.40}");
        }
        // `is .. in` joins two.
        let within = vec!["principal is Agent in User::\"a\""; 30].join(", ");
        let tests = joined(30, 0).join(" && ");
        assert_eq!(
            of(&format!("{tests} && [{within}] == []")),
            // `principal` is read twice in each: 30 parts more.
            30 * (30 + 30 + 1) / 10 + 30 / 2
        );
        // To read is to look among the tests.
        let read = format!("principal has b && principal{}", ".a".repeat(101));
        assert_eq!(of(&read), read_from(101 * 102 / 2, 1));
    }

    /// The checks to look for so many parts among so many tests.
    fn read_from(parts: u64, tests: u64) -> u64 {
        parts * u64::from(tests.ilog2() + 1) / super::LOOKED_AT_PER_CHECK
    }

    /// A value that is used whole can be as wide as the widest type: a named type counts with
    /// all that is in it, wherever it is named.
    #[test]
    fn a_value_used_whole_counts_with_its_width() {
        let of = "principal: Agent, resource: Tool, context: ";
        let wide = |n: usize| format!("{{ {}: Long }}", list(n, "n").replace(',', ": Long,"));
        let bound = |own: &str, context: &str| {
            let action = format!("action x appliesTo {{ {of} {context} }};");
            schema_with(&format!("{own}\n{action}"))
        };
        let checks = |bound: &Bound| bound.of("x").compare;
        assert_eq!(checks(&bound("", "{}")), 0);
        assert_eq!(checks(&bound("", &wide(1_200))), 100);
        // Inside another, in a set, and by name: 3 with 999 in each.
        let inner = wide(999);
        let by_name = format!("type T = {inner}; type S = Set<T>;");
        for (own, a) in [("", inner.as_str()), (&by_name, "T"), (&by_name, "S")] {
            let context = format!("{{ a: {a}, b: Set<{a}>, c: {{ d: {a} }} }}");
            assert_eq!(checks(&bound(own, &context)), (1 + 3 * 1_000) / 12, "{a}");
        }
        // A type of a namespace, named inside it and from outside.
        let own = format!("namespace N {{ type T = {}; type S = T; }}", wide(999));
        assert_eq!(checks(&bound(&own, "{ a: N::S }")), 1_000 / 12);
        // Each more doubles: no name is counted again and again.
        let mut doubled = String::from("type T0 = { a: Long };");
        for i in 1..60 {
            let of = format!("type T{i} = {{ a: T{0}, b: T{0} }};", i - 1);
            doubled.push_str(&of);
        }
        assert!(checks(&bound(&doubled, "{ a: T59 }")) > 1 << 55);
        // An entity type counts for every action, with its tags.
        let entity = format!("entity E tags {};", wide(960));
        assert_eq!(checks(&bound(&entity, "{}")), 80);

        let bound = bound("", &wide(1_200));
        let of = |text: &str| condition(&bound, text);
        assert_eq!(of("[context, context] == [context]"), 300);
        assert_eq!(of("context.n1 == context.n2"), 200);
        assert_eq!(of("principal.getTag(\"a\") == 1"), 100);
        assert_eq!(of("[{ a: context.n1 }, { a: { b: context } }] == []"), 200);
        assert_eq!(of("[1].contains(if true then context.n1 else 1)"), 100);
        assert_eq!(of("[principal].contains(context.n1)"), 100);
        for operator in ["containsAll", "containsAny"] {
            let text = format!("context.n1.{operator}(context.n2)");
            assert_eq!(of(&text), 200, "{text}");
        }
        assert_eq!(of("context.n1 != context.n2"), 200);
        assert_eq!(of("1 == context.n1 || context.n1 != 1"), 0);
        // Not where only an attribute of it is asked for, nor for what is no record, nor where
        // a record is always wrong: there it counts as a mistake.
        for no in [
            "principal.chain_depth.a.b == 1",
            "context.n1 + 1 < context.n2",
        ] {
            assert_eq!(of(no), 0, "{no}");
        }
        let scope = "principal, action == Action::\"x\", resource";
        let wrong = format!("permit({scope}) when {{ !context }};");
        assert_eq!(both(&bound, &wrong).1, 10 + 1 + 100);
        assert_eq!(of("context has n1 && context has n2"), 0);
        assert_eq!(of("principal == resource && action == action"), 0);
    }

    /// A type can name another, and so on: they are read without a stack for each.
    #[test]
    fn a_long_row_of_names_is_read_on_a_small_stack() {
        let mut row = String::from("type T0 = { a: Long };");
        for i in 1..20_000 {
            row.push_str(&format!("type T{i} = T{};", i - 1));
        }
        let schema = format!("{DEFAULT_SCHEMA}\n{row}\nentity E {{ a: T19999 }};");
        let small = std::thread::Builder::new().stack_size(1 << 20);
        let build = move || {
            PolicyEngineBuilder::new()
                .with_schema_str(&schema)
                .with_max_policy_checks(Some(1_000_000))
                .with_policies_str("permit(principal, action, resource);")
                .build()
                .map(drop)
        };
        small.spawn(build).unwrap().join().unwrap().unwrap();
    }

    /// A name with `::` is taken as it is written, as Cedar does.
    #[test]
    fn a_type_of_another_namespace_is_the_one_that_is_named() {
        let wide = format!("{{ {}: Long }}", list(959, "n").replace(',', ": Long,"));
        let bound = schema_with(&format!(
            "namespace A {{ type T = {wide}; }} namespace N::A {{ type T = Long; }} \
             namespace N {{ entity E {{ a: A::T }}; }} \
             action x appliesTo {{ principal: Agent, resource: Tool }};"
        ));
        assert_eq!(bound.of("x").compare, 960 / 12);
    }

    /// Actions: a group named by `action`, and those of more than one namespace.
    #[test]
    fn groups_of_actions_count_by_what_is_in_them() {
        let of = "appliesTo { principal: Agent, resource: Tool }";
        let bound = schema_with(&format!(
            "action x {of}; action small {of}; action {} in x; action g; action {} in g;",
            list(999, "m"),
            list(1_999, "o"),
        ));
        assert_eq!(bound.largest, 1_000);
        // `in` twice: the text, 2,998 pairs and the 3,001 actions with four types.
        let within = 2 * bound.within;
        let twice = "action in [action, if true then action else action] || action in action";
        assert_eq!(condition(&bound, twice), within + 4 * 10);
        // The scope takes one action with nothing in it: `action` is that one.
        let text = |own: &str| {
            format!("permit(principal, action == Action::\"small\", resource) when {{ {own} }};")
        };
        let without = text(&twice.replace("action", "Tool::\"abc\""));
        let once = |text: &str| both(&bound, text).0 - text.len() as u64 / super::BYTES_PER_CHECK;
        assert_eq!(once(&text(twice)), once(&without));
        // The largest group that has a request is what counts where the scope takes all.
        let all = |own: &str| format!("permit(principal, action, resource) when {{ {own} }};");
        let requests = requests_of(&bound);
        let without = all(&twice.replace("action", "Tool::\"abc\""));
        let per_request = |text: &str| text.len() as u64 / super::BYTES_PER_CHECK * requests;
        let more = both(&bound, &all(twice)).0 - per_request(&all(twice));
        let less = both(&bound, &without).0 - per_request(&without);
        assert_eq!(more - less, requests * 4 * 10);

        // A second namespace of actions: the pairs count 25 times as much.
        let two = |other: &str| {
            schema_with(&format!(
                "action g; action {} in g; namespace N {{ {other} }}",
                list(1_000, "m")
            ))
            .within
        };
        assert_eq!(two("entity E;"), 1_000 / 250 + 1_006 / 250);
        assert_eq!(
            two(&format!("entity E; action x {of};")
                .replace("Agent", "E")
                .replace("Tool", "E")),
            1_000 / 10 + 1_007 / 250
        );
    }

    /// Two sets are compared again at each level.
    #[test]
    fn sets_in_sets_count_by_their_levels() {
        let bound = schema_with("action x appliesTo { principal: Agent, resource: Tool };");
        let set = |n: usize, of: &str| format!("{}{of}{}", "[".repeat(n), "]".repeat(n));
        let of = |n: usize| {
            condition(
                &bound,
                &format!("{} == {}", set(n, "true"), set(n, "false")),
            )
        };
        assert_eq!(of(3), 0);
        assert_eq!(of(100), 100 * 101 / 100);
        // An `if` has the levels of its branches, and what gives no set has none.
        let branch = format!("[if true then {0} else {0}] == []", set(99, "true"));
        assert_eq!(
            condition(&bound, &branch),
            (2 * 99 * 100 / 2 + 100 + 1) / 100
        );
        let none = format!("[{}.contains(1)] == []", set(99, "1"));
        assert_eq!(condition(&bound, &none), (99 * 100 / 2 + 1 + 1) / 100);
    }

    /// What a mistake keeps: the elements of a set, records, and the name of a tag.
    #[test]
    fn what_a_mistake_keeps_counts() {
        let bound = schema_with("action x appliesTo { principal: Agent, resource: Tool };");
        let of = |condition: &str| {
            let scope = "principal, action == Action::\"x\", resource";
            both(&bound, &format!("permit({scope}) when {{ {condition} }};")).1
        };
        assert_eq!(of("[1, 2, 3] == []"), 2 + 1 + 6);
        assert_eq!(of("[{}, {}] == []"), 4 + 1 + 4 + 4);
        // The variable and the tag count ten each. The name has seven parts.
        let tag = "(if [1, 2, 3].isEmpty() then \"a\" else \"b\")";
        assert_eq!(
            of(&format!("principal.getTag({tag}) == 1")),
            // The larger branch counts once more.
            20 + 2 + 3 + 6 + 2 * (8 + 1)
        );
        // An `if` in an `if`, 20 times: the name counts as a tree with two of each branch.
        let nested = |n: usize| {
            let (open, close) = ("(if true then ".repeat(n), " else \"b\")".repeat(n));
            format!("principal.getTag({open}\"a\"{close}) == 1")
        };
        assert_eq!(of(&nested(1)), 20 + 2 + 1 + 2 * (4 + 1));
        assert!(of(&nested(20)) > 2 << 20, "{}", of(&nested(20)));
        assert_eq!(of(&nested(200)), u64::MAX);
    }

    /// The largest record is looked for in entity types, their tags and the action's context,
    /// and an action listed twice adds no search and no width.
    #[test]
    fn the_largest_record_of_a_request_is_found() {
        let wide = format!("{{ {}: Long }}", list(960, "n").replace(',', ": Long,"));
        let search = (960 * (1 + 12) + 2_770) / 25;
        let of = "appliesTo { principal: Agent, resource: Tool, context:";
        for own in [
            format!("entity E {wide}; action x {of} {{}} }};"),
            format!("entity E tags {wide}; action x {of} {{}} }};"),
            format!("action x {of} {wide} }};"),
        ] {
            let bound = schema_with(&own);
            let x = bound.of("x");
            assert_eq!((x.search, x.compare), (search, 80), "{own:.40}");
        }
        let space = format!(
            "namespace N {{ entity E; action x appliesTo {{ principal: E, resource: E, \
             context: {wide} }}; }}"
        );
        let bound = schema_with(&space);
        let x = bound.of[&"N::Action::\"x\"".parse().unwrap()];
        assert_eq!((x.search, x.compare), (search, 80));
        let listed = |n: usize| {
            let list = vec!["N::Action::\"x\""; n].join(", ");
            let policy: PolicySet = format!("permit(principal, action in [{list}], resource);")
                .parse()
                .unwrap();
            let scope = policy.policies().next().unwrap().action_constraint();
            let taken = bound.taken_by(&scope);
            (taken.requests, taken.search, taken.compare)
        };
        assert_eq!(listed(1), (1, search, 80));
        let all = bound.all;
        assert_eq!(listed(500), (all.requests, all.search, all.compare));
    }

    /// One policy has at most 20,000 bytes, and a mistake is told in at most 2,000.
    #[test]
    fn one_long_policy_and_a_long_mistake_are_cut() {
        let list = |n: usize| {
            let text = "principal, action == Action::\"s/t1\", resource";
            format!(
                "permit({text}) when {{ [{}] == [1] }};",
                vec!["1"; n].join(", ")
            )
        };
        let built = |text: &str| builder(text, Some(5_000_000)).build();
        built(&list(6_600)).unwrap();
        let e = built(&list(6_700)).unwrap_err().to_string();
        assert!(
            e.contains("more than 20000: put a long list into an attribute")
                && e.contains("a `forbid` with `unless` cannot"),
            "{e}"
        );
        builder(&list(6_700), None).build().unwrap();

        let name = "\u{e4}".repeat(490);
        let record = |n: usize| format!("{{ \"{name}\": {{ \"{name}{n}\": 1 }} }}");
        let wrong = format!(
            "permit(principal, action, resource) when {{ [{}, {}] == [] }};",
            record(1),
            record(2)
        );
        let e = |max| builder(&wrong, max).build().unwrap_err().to_string();
        let (cut, whole) = (e(Some(5_000_000)), e(None));
        assert!(whole.len() > 3_900, "{}", whole.len());
        let at = cut.find("...").expect("cut");
        let start = cut.find("the types").unwrap();
        assert!((1_990..=2_000).contains(&(at - start)), "{}", at - start);
        let schema = builder("", None).schema_text();
        let options = LintOptions {
            max_policy_checks: Some(5_000_000),
            ..LintOptions::default()
        };
        let report = lint_with_options(&wrong, &schema, options);
        let longest = report.issues.iter().map(|i| i.message.len()).max();
        assert!((1_990..=2_003).contains(&longest.unwrap()), "{longest:?}");
    }

    /// A load names the first twenty mistakes in ids and in obligations, each cut.
    #[test]
    fn a_load_tells_twenty_ids_and_obligations() {
        let e = |of: &str, end: &str, max| {
            let one = |i| format!("@id(\"{of}{i}\") {end} permit(principal, action, resource);");
            let text: String = (0..50).map(one).collect();
            let builder = builder(&text, max).with_platform_ids_reserved(true);
            builder.build().unwrap_err().to_string()
        };
        for (of, end) in [("platform:", ""), ("p", "@obligation(\"x\")")] {
            let told = |said: &str| {
                (0..50)
                    .filter(|i| said.contains(&format!("{of}{i}")))
                    .count()
            };
            let (cut, whole) = (e(of, end, Some(5_000_000)), e(of, end, None));
            assert!(cut.ends_with("; and 30 more"), "{cut}");
            assert_eq!(cut.matches("; ").count(), 20, "{cut}");
            assert_eq!(whole.matches("; ").count(), 49, "{whole}");
            assert!(told(&cut) < told(&whole), "{cut}");
        }
        // Each is cut too.
        let long = format!("platform:{}", "n".repeat(15_000));
        let (cut, whole) = (e(&long, "", Some(5_000_000)), e(&long, "", None));
        assert!((30_000..45_000).contains(&cut.len()), "{}", cut.len());
        assert!(whole.len() > 50 * 15_000, "{}", whole.len());
    }

    /// A guard has a bound wherever it is read: its first twenty mistakes are told, each cut.
    #[test]
    fn a_guard_tells_twenty_and_cuts_them() {
        let e = |text: &str| Guard::parse(text).unwrap_err().to_string();
        let many = |head: &str| {
            let one = |i| format!("@id(\"p{i}\") {head}(principal, action, resource);");
            (0..50).map(one).collect::<String>()
        };
        for head in ["permit", "@obligation(\"x\") forbid"] {
            let told = e(&many(head));
            assert!(told.ends_with("; and 30 more"), "{told}");
            assert_eq!(told.matches(" is refused").count(), 20, "{told}");
        }
        let long = "n".repeat(15_000);
        let twice = format!("@id(\"{long}\") forbid(principal, action, resource);").repeat(2);
        let wrong = format!("forbid(principal, action, resource) when {{ {long}() }};");
        for text in [twice, wrong] {
            let told = e(&text);
            assert!((2_000..2_200).contains(&told.len()), "{}", told.len());
        }
    }

    /// An action that the schema does not have is named by its first 200 characters.
    #[test]
    fn an_unknown_action_with_a_long_name_is_cut() {
        let long = "n".repeat(15_000);
        let text = format!("permit(principal, action == Action::\"{long}\", resource);");
        let told = builder(&text, Some(5_000_000)).build().unwrap_err();
        let told = told.to_string();
        assert!(
            told.contains("the schema has no action `Action::\"nnn"),
            "{told}"
        );
        assert!(told.len() < 400, "{}", told.len());
    }

    /// Names and paths that are too long are refused before Cedar validates.
    #[test]
    fn long_names_paths_and_ids_are_refused() {
        let built = |id: usize, condition: &str| {
            let text = format!(
                "@id(\"{}\") permit(principal, action, resource) when {{ {condition} }};",
                "i".repeat(id)
            );
            builder(&text, Some(5_000_000)).build()
        };
        let name = |n: usize| "q".repeat(n);
        let path = |n: usize| format!("principal has {}", vec!["a"; n].join("."));
        for (condition, refused) in [
            (
                format!("{{ {}: 1 }} == {{}}", name(1_001)),
                "attribute of 1001 bytes",
            ),
            (
                format!("context has {}", name(1_001)),
                "attribute of 1001 bytes",
            ),
            (
                format!("context has a.{}", name(1_001)),
                "attribute of 1001 bytes",
            ),
            (
                format!("context.{}", name(1_001)),
                "attribute of 1001 bytes",
            ),
            (path(11), "a path of 11 names, more than 10"),
        ] {
            let e = built(1, &condition).unwrap_err().to_string();
            assert!(e.contains(refused), "{e}");
        }
        built(200, &format!("context has {}", name(1_000))).unwrap();
        built(1, &path(10)).unwrap();
        let e = built(201, "true").unwrap_err().to_string();
        let short = format!("more than 200: `{}`...", "i".repeat(50));
        assert!(e.contains(&short) && e.len() < 200, "{e}");
        let template = format!(
            "@id(\"{}\") permit(principal == ?principal, action, resource);",
            "i".repeat(201)
        );
        let e = builder(&template, Some(5_000_000)).build().unwrap_err();
        assert!(e.to_string().contains(&short), "{e}");
    }

    /// Names that the schema does not have, and templates, are refused before Cedar looks for
    /// what was meant.
    #[test]
    fn what_the_schema_does_not_have_is_refused_first() {
        let e = |text: &str| {
            let e = builder(text, Some(1_000_000)).build().expect_err(text);
            e.to_string()
        };
        let when = |condition: &str| {
            e(&format!(
                "@id(\"p\") permit(principal, action, resource) when {{ {condition} }};"
            ))
        };
        let has_no = |e: String, what: &str| {
            let what = format!("[p] the schema has no {what}");
            assert!(e.contains(&what), "{e}");
        };
        has_no(
            when("action == Action::\"none\""),
            "action `Action::\"none\"`",
        );
        has_no(
            when("action in [N::Action::\"s/t1\"]"),
            "action `N::Action::\"s/t1\"`",
        );
        has_no(when("principal == Usr::\"a\""), "entity type `Usr`");
        has_no(when("principal is N::User"), "entity type `N::User`");
        for scope in ["principal is Usr", "principal == Usr::\"a\""] {
            let text = format!("@id(\"p\") permit({scope}, action, resource);");
            has_no(e(&text), "entity type `Usr`");
        }
        has_no(
            e("@id(\"p\") permit(principal, action, resource is Usr);"),
            "entity type `Usr`",
        );
        let long = format!("context.{} == 1", "x".repeat(1_001));
        assert!(when(&long).contains("an attribute of 1001 bytes, more than 1000"));
        let e = e("@id(\"t\") permit(principal == ?principal, action, resource);");
        assert!(e.contains("`t` is a template"), "{e}");
    }

    /// With a bound the policies are validated up to the first that has a mistake.
    #[test]
    fn the_mistakes_of_the_first_policy_are_told() {
        let wrong = |id: &str, n: usize| {
            let all = vec!["1 + \"a\" == 1"; n].join(" || ");
            format!("@id(\"{id}\") permit(principal, action, resource) when {{ {all} }};\n")
        };
        let warned = "@id(\"w\") permit(principal, action, resource) when { false };\n";
        let text = format!("{warned}{}{}", wrong("a", 25), wrong("b", 1));
        let e = |max| builder(&text, max).build().unwrap_err().to_string();
        let bounded = e(Some(5_000_000));
        assert_eq!(bounded.matches("[a]").count(), 20, "{bounded}");
        assert!(bounded.ends_with("; and 5 more") && !bounded.contains("[b]"));
        let all = e(None);
        assert_eq!(
            (all.matches("[a]").count(), all.matches("[b]").count()),
            (25, 1)
        );
        // The lint tells as many, and says where they are.
        let lint = |text: &str, max| {
            let options = LintOptions {
                max_policy_checks: max,
                ..LintOptions::default()
            };
            lint_with_options(text, &builder("", None).schema_text(), options)
        };
        let report = lint(&text, Some(5_000_000));
        assert_eq!(report.error_count(), 21, "{report:?}");
        assert!(report.issues.iter().any(|i| i.message == "and 5 more"));
        assert_eq!(lint(&text, None).error_count(), 26);
        // The first warnings of a set are told too.
        let many: String = (0..25)
            .map(|i| warned.replace("(\"w\")", &format!("(\"w{i}\")")))
            .collect();
        let told = |max| builder(&many, max).build().unwrap();
        let told = |max| told(max).validation_warnings().to_vec();
        assert_eq!((told(None).len(), told(Some(5_000_000)).len()), (25, 21));
        assert_eq!(told(Some(5_000_000)).last().unwrap(), "and 5 more");
        assert_eq!(lint(&many, Some(5_000_000)).issues.len(), 21);
        assert_eq!(lint(&many, None).issues.len(), 25);
        // The warnings are the same.
        let warnings = |max| builder(warned, max).build().unwrap();
        let of = |max| warnings(max).validation_warnings().to_vec();
        assert!(!of(None).is_empty());
        assert_eq!(of(None), of(Some(5_000_000)));
    }

    /// One policy whose mistakes could take more than the bound is refused, though it would
    /// take few checks if it had none.
    #[test]
    fn what_the_mistakes_of_a_policy_could_take_counts_for_it_alone() {
        let reads = "permit(principal, action, resource) when { resource.name == \"x\" };\n";
        let bound = bound_of(&builder("", None).schema_text());
        let (fits, mistakes) = both(&bound, reads);
        assert!(mistakes > 2 * fits);
        let max = fits + mistakes;
        // More of them take more only by what they take themselves.
        builder(&reads.repeat(3), Some(max)).build().unwrap();
        let e = builder(reads, Some(max - 1)).build().unwrap_err();
        let what = format!(
            "may take {max} checks, above max_policy_checks ({})",
            max - 1
        );
        assert!(e.to_string().contains(&what), "{e}");
    }

    /// The guard is counted apart, against the same bound, wherever it is put with an engine.
    #[test]
    fn a_guard_above_the_bound_is_refused() {
        let rule = "forbid(principal, action, resource) when { \"some\" == \"other\" };\n";
        let (few, many) = (rule.repeat(3), rule.repeat(4));
        let max = count(&few);
        let guard = |text: &str| std::sync::Arc::new(Guard::parse(text).unwrap());
        let refused = |r: Result<(), PolicyError>| {
            let e = r.unwrap_err().to_string();
            let what = format!("platform guard: the policies take {} checks", count(&many));
            assert!(e.contains(&what), "{e}");
        };
        let own = of_one_tool(3);
        let with = |text: &str| builder(&own, Some(max)).with_platform_guard(guard(text));
        let engine = with(&few).build().unwrap();
        refused(with(&many).build().map(drop));
        refused(engine.check_guard(&guard(&many)));
        refused(engine.with_guard(Some(guard(&many))).map(drop));
        engine.check_guard(&guard(&few)).unwrap();
        // Another guard keeps the bound.
        let engine = engine.with_guard(Some(guard(&rule.repeat(2)))).unwrap();
        refused(engine.check_guard(&guard(&many)));
        engine.with_policies_reloaded(&own).unwrap();
    }
}
