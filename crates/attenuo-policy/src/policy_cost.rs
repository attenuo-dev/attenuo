//! What the policies of one decision may cost, counted before Cedar runs.
//!
//! Most of what a policy does takes the same time whatever the call holds. A few operators read
//! a value from end to end, some of them more than once: a `like`, a comparison of two sets, an
//! `ip(..)` of a string. How often is fixed by the policy, and how long the value is by the call,
//! so the cost of a decision is a product of the two, and neither alone says anything of it.
//!
//! At load, [`PolicyCosts::of`] walks the whole expression of every policy (scope, `when` and
//! `unless`) and keeps its cost as a sum: so many units, and so many for each unit of size of
//! each part of the request the policy reads ([`Terms`]). At the decision, [`PolicyCosts::at`]
//! puts the sizes in, for the policies whose scope takes the action. Above [`MAX_POLICY_COST`]
//! the engine denies the call (`policy_cost_exceeded`), for the policy set and the platform guard
//! together. No policy set is refused for it, at load or later.
//!
//! **Size** ([`size_of`]): the bytes of a value's strings and member names, and [`NODE`] for each
//! value in it, itself included.
//!
//! **What is read.** `context.input.x`, and what is under it, is the argument `x`. `context.input`
//! and `context` are all arguments. Anything else that the text does not fix (an attribute of the
//! user or of an entity, a claim, `context.usage`, the output labels) counts as all the request
//! holds beside the arguments, measured at the decision: no value in it is larger. A value
//! that may be one of two (an `if`) counts as the larger, for each part of the request.
//!
//! **Never less.** Each count is at least what the evaluation does. Both sides of `&&`, `||` and
//! `if` count, though Cedar stops early, and so does a policy whose principal or resource does not
//! match. Sums and products saturate. What only depends on the policy text and is not listed
//! below (one step for each operator, the actions that a scope names) is not counted: the size
//! of the text bounds it.
//!
//! **The list screen** ([`crate::PolicyEngine::screen_tools`]) evaluates the same policies once
//! or twice for each tool of a list, with what only a call has left open. That is slower for
//! each byte, so it has a count of its own ([`PolicyCosts::of_screened`]), and one list may cost
//! [`MAX_POLICY_COST`] for all its tools together.
//!
//! The walk has no catch-all: a kind of expression or an operator that a new version of Cedar
//! adds does not compile until it is given its cost here.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use cedar_policy::{ActionConstraint, Entities, EntityUid, PolicySet};
use cedar_policy_core::ast::{BinaryOp, Expr, ExprKind, Pattern, PatternElem, UnaryOp, Var};
use serde_json::Value;

use crate::schema::GENERIC_ACTION;

/// The most units the policies of one decision may cost. A call above it is denied with reason
/// `policy_cost_exceeded` ([`crate::REASON_POLICY_COST_EXCEEDED`]). A unit is about a nanosecond
/// on the machine it was set on, so this is about a second.
pub const MAX_POLICY_COST: u64 = 1_000_000_000;

/// The size of a value beside the bytes of its strings.
const NODE: u64 = 64;

/// `like`: a copy of the text as characters. The steps through the pattern come on top
/// ([`like_weight`]).
const LIKE_COPY: u64 = 2;

/// `like` with a piece of the pattern after a `*`: the start of that piece at each character. One
/// of a single character with another `*` after it is found or not at its start. A longer one can
/// go wrong anywhere, and so can the last one, which must end where the text does.
const LIKE_START: (u64, u64) = (1, 4);

/// `==` of two values that may be sets: their elements, compared one after another.
const SETS: u64 = 2;

/// `containsAll` and `containsAny`: for each element of one set a search in the other, by hash or
/// in order. A search in order compares with many elements, and two sets or records that begin
/// alike are read far into at each of them.
const SEARCHES: u64 = 8;

/// `contains` with a value of a fixed size: the most comparisons of a search in order.
const SEARCH: u64 = 64;

/// `in` with a set: each element is copied out, then looked up among the ancestors.
const IN_SET: u64 = 2;

/// An extension function that parses a string (`ip`, `decimal`, `datetime`, `duration`). The
/// slowest is a duration with many zeros in front. An error of one holds a copy of the string.
const PARSE: u64 = 220;

/// The same function called with a string that the policy writes, beside [`PARSE`] for each byte
/// of it.
const PARSE_WRITTEN: u64 = 500;

/// The extension functions that take values made before, each a few numbers, and no string. Any
/// other one counts as one that parses.
const METHODS: &[&str] = &[
    "durationSince",
    "greaterThan",
    "greaterThanOrEqual",
    "isInRange",
    "isIpv4",
    "isIpv6",
    "isLoopback",
    "isMulticast",
    "lessThan",
    "lessThanOrEqual",
    "offset",
    "toDate",
    "toDays",
    "toHours",
    "toMilliseconds",
    "toMinutes",
    "toSeconds",
    "toTime",
];

/// The list screen, for each tool: the parts that do not grow.
const SCREEN_TOOL: u64 = 20_000;

/// The list screen: each policy of the set, whether its scope takes the tool or not, and each
/// part of the expression of one that does.
const SCREEN_POLICY: (u64, u64) = (1_000, 100);

/// The list screen: each action that the scope of a policy names, whether one of them is the
/// tool's or not. Cedar puts the list together as a set anew for each tool.
const SCREEN_ACTION: u64 = 600;

/// The list screen: how often the request beside the arguments is copied for each tool. What the
/// parts of a policy copy of it comes on top ([`Copied`]).
const SCREEN_COPY: u64 = 6;

/// The list screen: a copy of what a part holds that the policy writes. A record or a set in it
/// is taken apart into expressions and put together again, which is the more work the smaller
/// the values in it are.
const SCREEN_WRITTEN: u64 = 4;

/// The list screen: what each list and each object in the user's attributes counts beside its
/// size, for the same work.
const SCREEN_NESTED: u64 = 3 * NODE;

/// The list screen: what counting the cost of one tool takes by itself, whether the list has
/// room for the tool or not. For the tool, for each policy of the set and for each part of their
/// expressions.
const SCREEN_COUNT: (u64, u64, u64) = (5_000, 50, 10);

/// The size of `v` as this module counts it. A JSON number counts as a value without a string:
/// one that reaches Cedar as text has fewer than [`NODE`] characters.
pub(crate) fn size_of(v: &Value) -> u64 {
    let inside = match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(s) => bytes(s),
        Value::Array(items) => sum(items.iter().map(size_of)),
        Value::Object(members) => sum(members.iter().map(|(k, v)| member(k, v))),
    };
    NODE.saturating_add(inside)
}

/// What the lists and the objects among `attributes`, those of the user, add to the size of the
/// request for the list screen.
pub(crate) fn screened_beside_size(attributes: &BTreeMap<String, Value>) -> u64 {
    fn nested(v: &Value) -> u64 {
        match v {
            Value::Array(items) => 1 + sum(items.iter().map(nested)),
            Value::Object(members) => 1 + sum(members.values().map(nested)),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 0,
        }
    }
    sum(attributes.values().map(nested)).saturating_mul(SCREEN_NESTED)
}

/// The size of a string.
pub(crate) fn size_of_text(s: &str) -> u64 {
    NODE.saturating_add(bytes(s))
}

/// The size of a member of an object, or of an argument among all arguments.
fn member(name: &str, v: &Value) -> u64 {
    bytes(name).saturating_add(size_of(v))
}

fn bytes(s: &str) -> u64 {
    u64::try_from(s.len()).unwrap_or(u64::MAX)
}

fn sum(parts: impl Iterator<Item = u64>) -> u64 {
    parts.fold(0, u64::saturating_add)
}

/// A size or a cost: a fixed part, and so much for each unit of size of what the request holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Terms {
    fixed: u64,
    /// For all the arguments together.
    arguments: u64,
    /// For one argument, by name.
    argument: BTreeMap<String, u64>,
    /// For all the request holds beside the arguments.
    rest: u64,
}

impl Terms {
    fn fixed(n: u64) -> Self {
        Self {
            fixed: n,
            ..Self::default()
        }
    }

    fn rest() -> Self {
        Self {
            rest: 1,
            ..Self::default()
        }
    }

    fn arguments() -> Self {
        Self {
            arguments: 1,
            ..Self::default()
        }
    }

    fn argument(name: &str) -> Self {
        Self {
            argument: BTreeMap::from([(name.to_owned(), 1)]),
            ..Self::default()
        }
    }

    /// Whether the call has no part in it.
    fn is_fixed(&self) -> bool {
        self.rest == 0 && self.arguments == 0 && self.argument.is_empty()
    }

    fn joined(mut self, other: Self, join: impl Fn(u64, u64) -> u64) -> Self {
        self.fixed = join(self.fixed, other.fixed);
        self.arguments = join(self.arguments, other.arguments);
        self.rest = join(self.rest, other.rest);
        for (name, n) in other.argument {
            let of_it = self.argument.entry(name).or_default();
            *of_it = join(*of_it, n);
        }
        self
    }

    fn plus(self, other: Self) -> Self {
        self.joined(other, u64::saturating_add)
    }

    /// At least the size of either.
    fn larger(self, other: Self) -> Self {
        self.joined(other, u64::max)
    }

    fn times(mut self, n: u64) -> Self {
        self.fixed = self.fixed.saturating_mul(n);
        self.arguments = self.arguments.saturating_mul(n);
        self.rest = self.rest.saturating_mul(n);
        for of_it in self.argument.values_mut() {
            *of_it = of_it.saturating_mul(n);
        }
        self
    }
}

/// What the walk knows of an expression.
struct Walked {
    /// The most its value can be large.
    size: Terms,
    /// What evaluating it costs.
    cost: Terms,
    /// Its value is written out in the policy and is no set, nor holds one.
    plain: bool,
}

impl Walked {
    /// A value of a fixed size (a boolean, a number, an entity's name) that costs `cost`.
    fn small(cost: Terms) -> Self {
        Self {
            size: Terms::fixed(NODE),
            cost,
            plain: false,
        }
    }
}

/// `context`, `context.input`, `context.input.x` or what is under them, read by its path: the
/// size of it. `None` for any other expression.
fn read_by_path(e: &Expr) -> Option<Terms> {
    let mut path = Vec::new();
    let mut at = e;
    while let ExprKind::GetAttr { expr, attr } = at.expr_kind() {
        path.push(attr.as_str());
        at = expr;
    }
    if !matches!(at.expr_kind(), ExprKind::Var(Var::Context)) {
        return None;
    }
    let mut path = path.into_iter().rev();
    Some(match (path.next(), path.next()) {
        (None, _) => Terms::arguments().plus(Terms::rest()),
        (Some("input"), None) => Terms::arguments(),
        // The arguments hold no entity, so what is under one is a part of it.
        (Some("input"), Some(name)) => Terms::argument(name),
        (Some(_), _) => Terms::rest(),
    })
}

/// What evaluating a policy with open values may copy: the value of each part once. Cedar puts a
/// record, a set or a call together anew when one member is open, with a copy of every other one.
#[derive(Debug, Clone, Copy, Default)]
struct Copied {
    /// How many parts the expression has.
    parts: u64,
    /// The sizes that no request changes. An argument is open, so it has the size of one value.
    fixed: u64,
    /// How many times all the request holds beside the arguments.
    rest: u64,
}

impl Copied {
    fn add(&mut self, size: &Terms) {
        let open = sum(size.argument.values().copied()).saturating_add(size.arguments);
        self.parts = self.parts.saturating_add(1);
        self.fixed = self
            .fixed
            .saturating_add(size.fixed)
            .saturating_add(open.saturating_mul(NODE));
        self.rest = self.rest.saturating_add(size.rest);
    }
}

/// Walk `e` and what is under it, each part once, and count in `copied` what each may copy.
fn walk(e: &Expr, copied: &mut Copied) -> Walked {
    let walked = walk_into(e, copied);
    copied.add(&walked.size);
    walked
}

fn walk_into(e: &Expr, copied: &mut Copied) -> Walked {
    match e.expr_kind() {
        ExprKind::Lit(literal) => Walked {
            size: Terms::fixed(NODE.saturating_add(bytes(&literal.to_string()))),
            cost: Terms::default(),
            plain: true,
        },
        ExprKind::Var(_) => Walked {
            // The principal, the action and the resource are names of entities.
            size: read_by_path(e).unwrap_or_else(Terms::rest),
            cost: Terms::default(),
            plain: false,
        },
        // The name of the entity a template is linked with, and a value left open, which only
        // the list screen evaluates with: neither is in the arguments.
        ExprKind::Slot(_) | ExprKind::Unknown(_) => Walked {
            size: Terms::rest(),
            cost: Terms::default(),
            plain: false,
        },
        ExprKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => {
            let (test, then, or) = (
                walk(test_expr, copied),
                walk(then_expr, copied),
                walk(else_expr, copied),
            );
            Walked {
                size: then.size.larger(or.size),
                cost: test.cost.plus(then.cost).plus(or.cost),
                plain: then.plain && or.plain,
            }
        }
        ExprKind::And { left, right } | ExprKind::Or { left, right } => {
            Walked::small(walk(left, copied).cost.plus(walk(right, copied).cost))
        }
        ExprKind::UnaryApp { op, arg } => match op {
            UnaryOp::Not | UnaryOp::Neg | UnaryOp::IsEmpty => Walked::small(walk(arg, copied).cost),
        },
        ExprKind::BinaryApp { op, arg1, arg2 } => {
            let (a, b) = (walk(arg1, copied), walk(arg2, copied));
            let own = binary(*op, &a, &b);
            Walked {
                // A tag is an entity's.
                size: match op {
                    BinaryOp::GetTag => Terms::rest(),
                    BinaryOp::Eq
                    | BinaryOp::Less
                    | BinaryOp::LessEq
                    | BinaryOp::Add
                    | BinaryOp::Sub
                    | BinaryOp::Mul
                    | BinaryOp::In
                    | BinaryOp::Contains
                    | BinaryOp::ContainsAll
                    | BinaryOp::ContainsAny
                    | BinaryOp::HasTag => Terms::fixed(NODE),
                },
                cost: a.cost.plus(b.cost).plus(own),
                plain: false,
            }
        }
        ExprKind::ExtensionFunctionApp { fn_name, args } => {
            let mut all = Walked {
                size: Terms::fixed(NODE),
                cost: Terms::default(),
                plain: true,
            };
            let parses = !METHODS.contains(&fn_name.to_string().as_str());
            let mut read = Terms::default();
            for arg in args.iter().map(|arg| walk(arg, copied)) {
                if parses && arg.size.is_fixed() {
                    let text = arg.size.fixed.saturating_sub(NODE);
                    let written = text.saturating_mul(PARSE).saturating_add(PARSE_WRITTEN);
                    all.cost = all.cost.plus(Terms::fixed(written));
                } else if parses {
                    all.cost = all.cost.plus(arg.size.clone().times(PARSE));
                }
                read = read.plus(arg.size);
                all.cost = all.cost.plus(arg.cost);
                all.plain &= arg.plain;
            }
            // The value keeps what it was made from.
            all.size = all.size.plus(read);
            all
        }
        ExprKind::GetAttr { expr, attr: _ } => {
            let of = walk(expr, copied);
            Walked {
                // Of a record it is a part of the record, of an entity it is beside the
                // arguments.
                size: read_by_path(e).unwrap_or_else(|| of.size.larger(Terms::rest())),
                cost: of.cost,
                // An attribute of an entity that the policy names is not in the policy.
                plain: false,
            }
        }
        ExprKind::HasAttr { expr, attr: _ }
        | ExprKind::ExtHasAttr { expr, attrs: _ }
        | ExprKind::Is {
            expr,
            entity_type: _,
        } => Walked::small(walk(expr, copied).cost),
        ExprKind::Like { expr, pattern } => {
            let of = walk(expr, copied);
            Walked::small(of.cost.plus(of.size.times(like_weight(pattern))))
        }
        ExprKind::Set(items) => {
            let mut size = Terms::default();
            let mut cost = Terms::default();
            for item in items.iter().map(|item| walk(item, copied)) {
                size = size.plus(item.size);
                cost = cost.plus(item.cost);
            }
            // Sorted, rid of its doubles, and hashed. The sort of up to 20 elements compares each
            // with half of the others. Values that the policy writes are short: one weight.
            let n = u64::try_from(items.len()).unwrap_or(u64::MAX);
            let compared = (n / 2).min(10).max(u64::from(n.max(1).ilog2())) + 5;
            let mut sorted = size.clone().times(compared);
            sorted.fixed = size.fixed.saturating_mul(4);
            Walked {
                cost: cost.plus(sorted),
                size: size.plus(Terms::fixed(NODE)),
                plain: false,
            }
        }
        ExprKind::Record(members) => {
            let mut all = Walked {
                size: Terms::fixed(NODE),
                cost: Terms::default(),
                plain: true,
            };
            for (name, member) in members.iter() {
                let of = walk(member, copied);
                all.size = all.size.plus(of.size).plus(Terms::fixed(bytes(name)));
                all.cost = all.cost.plus(of.cost);
                all.plain &= of.plain;
            }
            all
        }
    }
}

/// What a binary operator costs once both sides have their values.
fn binary(op: BinaryOp, a: &Walked, b: &Walked) -> Terms {
    let both = || a.size.clone().plus(b.size.clone());
    match op {
        // Two values are compared up to the end of the shorter. A set is different: each
        // element of one is looked up in the other.
        BinaryOp::Eq => match (a.plain, b.plain) {
            (true, _) => a.size.clone(),
            (_, true) => b.size.clone(),
            (false, false) => both().times(SETS),
        },
        // Of numbers, or of the numbers that a date or a duration holds.
        BinaryOp::Less | BinaryOp::LessEq | BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul => {
            Terms::default()
        }
        BinaryOp::In => b.size.clone().times(IN_SET),
        BinaryOp::Contains if b.size.is_fixed() => b.size.clone().times(SEARCH),
        // The search compares with different elements, so with no more than the set holds.
        BinaryOp::Contains => both().times(SETS),
        BinaryOp::ContainsAll | BinaryOp::ContainsAny => both().times(SEARCHES),
        BinaryOp::GetTag | BinaryOp::HasTag => b.size.clone(),
    }
}

/// How much `like` costs for each character of the text.
///
/// Cedar looks for the piece of the pattern after a `*` at one character after another, and
/// starts the piece anew at the next one when it does not match. So a character is read once
/// for each start whose match reaches it: at most as many as the piece has of its own ends that
/// are also its beginnings, one inside the other. An ordinary phrase has 1 to 3 of those, a run
/// of one letter as many as it is long.
fn like_weight(pattern: &Pattern) -> u64 {
    let mut deepest: u64 = 0;
    let mut starts = 0;
    let mut piece = Vec::new();
    let mut after_a_wildcard = false;
    for elem in pattern.iter() {
        match elem {
            PatternElem::Char(c) => {
                piece.push(*c);
                if after_a_wildcard {
                    let (single, longer) = LIKE_START;
                    starts = starts.max(if piece.len() == 1 { single } else { longer });
                }
            }
            PatternElem::Wildcard => {
                deepest = deepest.max(steps_in(&piece, after_a_wildcard));
                piece.clear();
                after_a_wildcard = true;
            }
        }
    }
    if after_a_wildcard && !piece.is_empty() {
        starts = LIKE_START.1;
    }
    deepest = deepest.max(steps_in(&piece, after_a_wildcard));
    LIKE_COPY.saturating_add(starts).saturating_add(deepest)
}

/// The most starts of `piece` that can match up to the same character of a text. The piece
/// before the first `*` has one start, that of the text.
fn steps_in(piece: &[char], after_a_wildcard: bool) -> u64 {
    if !after_a_wildcard || piece.is_empty() {
        return u64::from(!piece.is_empty());
    }
    // For each beginning of the piece: the length of its longest proper end that is a beginning
    // too, and how many there are, one inside the other.
    let mut longest = vec![0_usize; piece.len()];
    let mut nested = vec![1_u64; piece.len()];
    let mut length = 0;
    for at in 1..piece.len() {
        while length > 0 && piece[at] != piece[length] {
            length = longest[length - 1];
        }
        if piece[at] == piece[length] {
            length += 1;
        }
        longest[at] = length;
        if length > 0 {
            nested[at] = nested[length - 1].saturating_add(1);
        }
    }
    nested.into_iter().max().unwrap_or(0)
}

/// The actions a policy's scope takes.
#[derive(Debug, PartialEq, Eq)]
enum Actions {
    Any,
    Under(Vec<EntityUid>),
}

impl Actions {
    /// How many actions the scope names.
    fn named(&self) -> u64 {
        match self {
            Self::Any => 0,
            Self::Under(these) => u64::try_from(these.len()).unwrap_or(u64::MAX),
        }
    }

    /// Whether the scope takes `action`, which is under the actions that `above` answers for.
    fn take(&self, action: &EntityUid, above: impl Fn(&EntityUid) -> bool) -> bool {
        match self {
            Self::Any => true,
            Self::Under(these) => these.iter().any(|a| a == action || above(a)),
        }
    }
}

/// The cost of one policy.
#[derive(Debug)]
struct PolicyCost {
    id: String,
    actions: Actions,
    cost: Terms,
    /// What the list screen copies for it.
    copied: Copied,
}

/// The policy whose cost grows fastest with the size of an argument.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HeaviestPolicy {
    /// Its id.
    pub policy_id: String,
    /// The units it costs for each byte of an argument: of the one it reads most, and of those
    /// it reads as a whole. The policies of a decision may cost [`MAX_POLICY_COST`] together.
    pub units_per_byte: u64,
}

/// The costs of the policies of a set, or of a set and the guard.
#[derive(Debug, Clone, Default)]
pub(crate) struct PolicyCosts(Vec<Arc<PolicyCost>>);

/// Whether `action` is the one that every tool's action is under.
fn is_generic(action: &EntityUid) -> bool {
    action.id().unescaped() == GENERIC_ACTION
}

impl PolicyCosts {
    /// The costs of `policies`. With `approval_ids`, the policies that ask for an approval, the
    /// engine may evaluate all others once more without these, so the others count twice.
    pub(crate) fn of(policies: &PolicySet, approval_ids: &BTreeSet<String>) -> Self {
        let costs = policies.policies().map(|p| {
            let id = p.id().to_string();
            let core: &cedar_policy_core::ast::Policy = p.as_ref();
            let mut copied = Copied::default();
            let mut cost = walk(core.condition_ref(), &mut copied).cost;
            if !approval_ids.is_empty() && !approval_ids.contains(&id) {
                cost = cost.times(2);
            }
            let actions = match p.action_constraint() {
                ActionConstraint::Any => Actions::Any,
                ActionConstraint::In(these) => Actions::Under(these),
                ActionConstraint::Eq(this) => Actions::Under(vec![this]),
            };
            Arc::new(PolicyCost {
                id,
                actions,
                cost,
                copied,
            })
        });
        Self(costs.collect())
    }

    /// The costs of both.
    pub(crate) fn union(&self, other: &Self) -> Self {
        Self(self.0.iter().chain(&other.0).cloned().collect())
    }

    /// What the policies that take `action` cost for a call with `arguments`, whose request is
    /// `rest` large beside them.
    pub(crate) fn at(
        &self,
        action: &EntityUid,
        entities: &Entities,
        arguments: &BTreeMap<String, Value>,
        rest: u64,
    ) -> u64 {
        let above = |a: &EntityUid| entities.is_ancestor_of(a, action);
        Self::total(self.taking(action, above), arguments, rest)
    }

    /// What one evaluation of the list screen costs for the tool of `action`, which is under
    /// `above`: its request is `rest` large and holds no argument.
    pub(crate) fn of_screened(&self, action: &EntityUid, above: &EntityUid, rest: u64) -> u64 {
        let taken: Vec<_> = self.taking(action, |a| a == above).collect();
        self.screened(&taken, rest)
    }

    /// What one [`of_screened`](Self::of_screened) takes by itself.
    pub(crate) fn of_counting(&self) -> u64 {
        let (tool, policy, part) = SCREEN_COUNT;
        let policies = u64::try_from(self.0.len()).unwrap_or(u64::MAX);
        sum(self.0.iter().map(|p| p.copied.parts))
            .saturating_mul(part)
            .saturating_add(policies.saturating_mul(policy))
            .saturating_add(tool)
    }

    fn screened(&self, taken: &[&PolicyCost], rest: u64) -> u64 {
        let policies = u64::try_from(self.0.len()).unwrap_or(u64::MAX);
        let actions = sum(self.0.iter().map(|p| p.actions.named()));
        let parts = sum(taken.iter().map(|p| p.copied.parts));
        let fixed = sum(taken.iter().map(|p| p.copied.fixed));
        let copies = sum(taken.iter().map(|p| p.copied.rest)).saturating_add(SCREEN_COPY);
        Self::total(taken.iter().copied(), &BTreeMap::new(), rest)
            .saturating_add(copies.saturating_mul(rest))
            .saturating_add(fixed.saturating_mul(SCREEN_WRITTEN))
            .saturating_add(policies.saturating_mul(SCREEN_POLICY.0))
            .saturating_add(actions.saturating_mul(SCREEN_ACTION))
            .saturating_add(parts.saturating_mul(SCREEN_POLICY.1))
            .saturating_add(SCREEN_TOOL)
    }

    /// The costs of the policies whose scope takes `action`.
    fn taking<'a>(
        &'a self,
        action: &'a EntityUid,
        above: impl Fn(&EntityUid) -> bool + 'a,
    ) -> impl Iterator<Item = &'a PolicyCost> {
        let all = self.0.iter().map(Arc::as_ref);
        all.filter(move |p| p.actions.take(action, &above))
    }

    fn total<'a>(
        taken: impl Iterator<Item = &'a PolicyCost>,
        arguments: &BTreeMap<String, Value>,
        rest: u64,
    ) -> u64 {
        let mut all: Option<u64> = None;
        let mut by_name: HashMap<&str, u64> = HashMap::new();
        let mut total: u64 = 0;
        for Terms {
            fixed,
            arguments: of_all,
            argument,
            rest: of_rest,
        } in taken.map(|p| &p.cost)
        {
            total = total
                .saturating_add(*fixed)
                .saturating_add(of_rest.saturating_mul(rest));
            if *of_all > 0 {
                let size = *all.get_or_insert_with(|| {
                    NODE.saturating_add(sum(arguments.iter().map(|(k, v)| member(k, v))))
                });
                total = total.saturating_add(of_all.saturating_mul(size));
            }
            for (name, of_it) in argument {
                let size = *by_name
                    .entry(name)
                    .or_insert_with(|| arguments.get(name).map_or(0, size_of));
                total = total.saturating_add(of_it.saturating_mul(size));
            }
        }
        total
    }

    /// Says so when what the policies cost on every call of some action, one without arguments
    /// too, is more than half of the bound: an operator sees it before a call is denied for it.
    pub(crate) fn warning(&self) -> Option<String> {
        let mut of_all: u64 = 0;
        let mut by_action: HashMap<&EntityUid, u64> = HashMap::new();
        for policy in &self.0 {
            match &policy.actions {
                Actions::Under(these) if !these.iter().any(is_generic) => {
                    for action in these.iter().collect::<HashSet<_>>() {
                        let sum = by_action.entry(action).or_default();
                        *sum = sum.saturating_add(policy.cost.fixed);
                    }
                }
                Actions::Any | Actions::Under(_) => {
                    of_all = of_all.saturating_add(policy.cost.fixed);
                }
            }
        }
        let always = of_all.saturating_add(by_action.into_values().max().unwrap_or(0));
        (always > MAX_POLICY_COST / 2).then(|| {
            format!(
                "the policies cost up to {always} units on a call without arguments, and a call may \
                 cost {MAX_POLICY_COST}: a call above that is denied with `policy_cost_exceeded`. \
                 Name the action in the scope of the policies, and put long lists that they write (of \
                 `ip(..)`, for example) into fewer of them"
            )
        })
    }

    /// The policy that costs most for each byte of an argument, the first by id among equals.
    /// `None` when none costs more on a larger one.
    pub(crate) fn heaviest(&self) -> Option<HeaviestPolicy> {
        let weight = |c: &Terms| {
            let one = c.argument.values().copied().max().unwrap_or(0);
            c.arguments.saturating_add(one)
        };
        let of_all = self.0.iter().map(|p| (p.id.as_str(), weight(&p.cost)));
        of_all
            .filter(|(_, weight)| *weight > 0)
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
            .map(|(id, units_per_byte)| HeaviestPolicy {
                policy_id: id.to_owned(),
                units_per_byte,
            })
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use serde_json::json;

    use super::*;

    /// The cost of a policy with this condition, less that of its scope.
    fn cost(condition: &str) -> Terms {
        let text = format!("permit(principal, action, resource) when {{ {condition} }};");
        let set = PolicySet::from_str(&text).unwrap_or_else(|e| panic!("{condition}: {e}"));
        let costs = PolicyCosts::of(&set, &BTreeSet::new());
        assert_eq!(costs.0.len(), 1);
        assert_eq!(costs.0[0].actions, Actions::Any);
        costs.0[0].cost.clone()
    }

    /// `x` for each unit of the argument `x`, `all` for each of all arguments, `rest` for each
    /// of the rest.
    fn read(cost: &Terms) -> (u64, u64, u64) {
        let x = cost.argument.get("x").copied().unwrap_or(0);
        let named = usize::from(cost.argument.contains_key("x"));
        assert_eq!(cost.argument.len(), named, "{cost:?}");
        (x, cost.arguments, cost.rest)
    }

    #[test]
    fn the_weight_of_a_pattern() {
        let of = |pattern: &str| {
            let (x, all, rest) = read(&cost(&format!("context.input.x like \"{pattern}\"")));
            assert_eq!((all, rest), (0, 0), "{pattern}");
            x
        };
        let run = |c: &str, n: usize| c.repeat(n);
        for (pattern, weight) in [
            // The copy alone, and one pass from the start of the text.
            ("", 2),
            ("*", 2),
            ("exact", 3),
            ("acme/*", 3),
            (&format!("{}*", run("a", 500)), 3),
            // One character looked for.
            ("*%*", 4),
            ("*.md", 7),
            ("*\\*", 7),
            // One that must be the end of the text.
            ("*%", 7),
            ("acme/*%", 7),
            ("*a*%", 7),
            // A piece that does not overlap itself, and ones that do.
            ("acme/*/*", 4),
            ("*BEGIN PRIVATE KEY*", 7),
            ("*abab*", 8),
            ("*abcabcabc*", 9),
            ("*aab*", 8),
            (&format!("*{}b*", run("a", 64)), 70),
            (&format!("*{}b*", run("a", 19_800)), 19_806),
            (&format!("*{}c", run("ab", 50)), 56),
            // The heaviest piece counts, not their sum.
            (&run("a*", 1_000), 4),
            (&format!("*{}*{}*", run("a", 10), run("b", 20)), 26),
            // By character, not by byte.
            ("*\u{448}\u{448}*", 8),
        ] {
            assert_eq!(of(pattern), weight, "{pattern:.40}");
        }
    }

    /// The steps [`like_weight`] counts are never fewer than the ones the matcher takes, as in
    /// `Pattern::wildcard_match`, on short texts of two letters: there every overlap happens.
    #[test]
    fn a_pattern_never_takes_more_steps_than_its_weight() {
        fn steps(pattern: &[Option<char>], text: &[char]) -> u64 {
            let (mut i, mut j, mut star, mut from, mut n) = (0, 0, None, 0, 0);
            while i < text.len() && star.is_none_or(|s| s != pattern.len() - 1) {
                n += 1;
                match pattern.get(j) {
                    Some(None) => {
                        (star, from) = (Some(j), i);
                        j += 1;
                    }
                    Some(Some(c)) if *c == text[i] => (i, j) = (i + 1, j + 1),
                    _ => match star {
                        Some(s) => (j, i, from) = (s + 1, from + 1, from + 1),
                        None => return n,
                    },
                }
            }
            n
        }
        let words = |letters: &str, longest: u32| {
            let letters: Vec<char> = letters.chars().collect();
            let base = letters.len();
            let mut all = Vec::new();
            for length in 0..=longest {
                for mut n in 0..base.pow(length) {
                    let mut word = String::new();
                    for _ in 0..length {
                        word.push(letters[n % base]);
                        n /= base;
                    }
                    all.push(word);
                }
            }
            all
        };
        let texts: Vec<Vec<char>> = words("ab", 9)
            .iter()
            .map(|t| t.chars().collect())
            .chain(["a".repeat(60), "ab".repeat(30), "aab".repeat(20)].map(|t| t.chars().collect()))
            .collect();
        for word in words("ab*", 6) {
            let elems: Vec<PatternElem> = word
                .chars()
                .map(|c| match c {
                    '*' => PatternElem::Wildcard,
                    c => PatternElem::Char(c),
                })
                .collect();
            let weight = like_weight(&Pattern::from(elems));
            let pattern: Vec<Option<char>> =
                word.chars().map(|c| (c != '*').then_some(c)).collect();
            for text in &texts {
                // One step for each `*` comes on top, whatever the text is.
                let most = weight * text.len() as u64 + pattern.len() as u64;
                assert!(steps(&pattern, text) <= most, "{word} on {text:?}");
            }
        }
    }

    /// Every operator: what it costs for each unit of `x`, of all arguments and of the rest.
    #[test]
    fn the_cost_of_every_operator() {
        let x = "context.input.x";
        for (condition, want) in [
            // No part of the request is read from end to end.
            ("true", (0, 0, 0)),
            ("context.input has x", (0, 0, 0)),
            ("context has input.x", (0, 0, 0)),
            ("context.input.x", (0, 0, 0)),
            ("!context.input.x || context.input.x && true", (0, 0, 0)),
            ("-context.input.x < 5", (0, 0, 0)),
            ("context.input.x <= 5", (0, 0, 0)),
            ("context.input.x + 1 - 2 * context.input.x > 5", (0, 0, 0)),
            ("context.input.x.isEmpty()", (0, 0, 0)),
            ("context.input.x is User", (0, 0, 0)),
            ("principal.tag", (0, 0, 0)),
            ("context.input.x.contains(\"a\")", (0, 0, 0)),
            ("context.input.x == \"a\"", (0, 0, 0)),
            ("\"a\" != context.input.x", (0, 0, 0)),
            ("{a: 1, b: \"x\"} == context.input.x", (0, 0, 0)),
            ("ip(\"10.0.0.1\") == context.input.x", (0, 0, 0)),
            ("context.input.x.lessThan(decimal(\"1.0\"))", (0, 0, 0)),
            ("context.input.x.isInRange(ip(\"10.0.0.0/8\"))", (0, 0, 0)),
            ("context.input.x.toDate() < datetime(\"2026-01-01\")", (0, 0, 0)),
            ("context.input.x in User::\"a\"", (0, 0, 0)),
            // Compared.
            ("context.input.x == context.input.x", (4, 0, 0)),
            ("context.input.x == [\"a\"]", (2, 0, 0)),
            ("context.input.x != {a: [1]}", (2, 0, 0)),
            ("context.input.x == principal", (2, 0, 2)),
            ("context.input.x.containsAll([\"a\"])", (8, 0, 0)),
            ("[\"a\"].containsAny(context.input.x)", (8, 0, 0)),
            ("principal.roles.contains(context.input.x)", (2, 0, 2)),
            ("context.input.x.contains(principal.id)", (2, 0, 2)),
            ("principal in context.input.x", (2, 0, 0)),
            ("principal in resource", (0, 0, 2)),
            ("principal.hasTag(context.input.x)", (1, 0, 0)),
            ("principal.getTag(context.input.x)", (1, 0, 0)),
            // Made: a set of one, of four, and what reads it.
            ("[context.input.x] == [1]", (5 + 2, 0, 0)),
            ("[context.input.x, 1, 2, 3].isEmpty()", (7, 0, 0)),
            ("{a: context.input.x}.a", (0, 0, 0)),
            ("{a: context.input.x} == context.input.x", (4, 0, 0)),
            // Parsed. The value made keeps the text, so it is compared too.
            ("ip(context.input.x).isLoopback()", (220, 0, 0)),
            ("decimal(context.input.x) == datetime(principal.d)", (222, 0, 222)),
            // Read through another expression.
            ("context.input.x.deep.er like \"*\"", (2, 0, 0)),
            ("context[\"input\"][\"x\"] like \"*\"", (2, 0, 0)),
            ("(if true then context.input.x else 1) like \"*\"", (2, 0, 0)),
            ("(if true then context.input.x else principal.id) like \"*\"", (2, 0, 2)),
            ("(if true then context else context).input.x like \"*\"", (0, 2, 2)),
            ("{a: context.input.x, b: principal.id}.a like \"*\"", (2, 0, 2)),
            ("context.input == context.input", (0, 4, 0)),
            ("context == {a: [1]}", (0, 2, 2)),
            ("context.usage.x like \"*\"", (0, 0, 2)),
            ("context.originating_user.attributes.input.x like \"*\"", (0, 0, 2)),
            ("principal.input.x like \"*\"", (0, 0, 2)),
            ("principal.getTag(\"input\").x like \"*\"", (0, 0, 2)),
            ("context.input.x like \"*\" && context.input.x like \"*\"", (4, 0, 0)),
            ("if context.input.x like \"*\" then context.input.x like \"*\" else context.input.x like \"*\"", (6, 0, 0)),
            ("[context.input.x like \"*\"] == {a: context.input.x like \"*\"}", (4, 0, 0)),
        ] {
            assert_eq!(read(&cost(condition)), want, "{condition}");
        }
        // The fixed part: what the policy holds is weighed too when an operator reads it.
        let of_scope = cost("true").fixed;
        let fixed = |c: &str| cost(c).fixed - of_scope;
        assert_eq!(fixed(x), 0);
        assert_eq!(fixed("\"aaaa\" like \"*aab*\""), (64 + 6) * 8);
        assert_eq!(fixed("context.input.x.contains(\"aaaa\")"), (64 + 6) * 64);
        assert_eq!(fixed("context.input.x == \"aaaa\""), 64 + 6);
        assert_eq!(fixed("[\"aaaa\", \"b\"].isEmpty()"), (70 + 67) * 4);
        // `"10.0.0.1"` has ten bytes, and the address keeps them.
        assert_eq!(fixed("ip(\"10.0.0.1\").isLoopback()"), 500 + 220 * 10);
        // A set of values of the call: by how many there are, 20 and 21 and 2,048 of them.
        for (n, weight) in [(8, 9), (20, 15), (21, 15), (1_023, 15), (2_048, 16)] {
            let of_x = format!("[{}].isEmpty()", vec!["context.input.x"; n].join(", "));
            assert_eq!(read(&cost(&of_x)), (n as u64 * weight, 0, 0), "{n}");
        }
    }

    /// A template link is weighed as its template, and a scope by its operators.
    #[test]
    fn scopes_and_links() {
        let mut set = PolicySet::from_str(
            "@id(\"t\") permit(principal == ?principal, action, resource in ?resource)
             when { context.input.x like \"*\" };",
        )
        .unwrap();
        let template = set.templates().next().unwrap().id().clone();
        let uid = |s: &str| EntityUid::from_str(s).unwrap();
        let slots = HashMap::from([
            (cedar_policy::SlotId::principal(), uid("User::\"a\"")),
            (cedar_policy::SlotId::resource(), uid("Tool::\"b\"")),
        ]);
        let link = cedar_policy::PolicyId::new("linked");
        set.link(template, link, slots).unwrap();
        let costs = PolicyCosts::of(&set, &BTreeSet::new());
        assert_eq!(costs.0.len(), 1, "a template alone decides nothing");
        assert_eq!(costs.0[0].id, "linked");
        assert_eq!(read(&costs.0[0].cost), (2, 0, 2 * 2 + 2));
    }

    fn at(policies: &str, approvals: &[&str], action: &str, arguments: Value) -> u64 {
        let set = PolicySet::from_str(policies).unwrap();
        let approvals = approvals.iter().map(|a| (*a).to_owned()).collect();
        let costs = PolicyCosts::of(&set, &approvals);
        let entities = json!([
            {"uid": {"type": "Action", "id": "s/t"}, "attrs": {},
             "parents": [{"type": "Action", "id": "invoke"}]},
            {"uid": {"type": "Action", "id": "invoke"}, "attrs": {}, "parents": []},
        ]);
        let entities = Entities::from_json_value(entities, None).unwrap();
        let action = EntityUid::from_str(&format!("Action::\"{action}\"")).unwrap();
        let arguments = serde_json::from_value(arguments).unwrap();
        costs.at(&action, &entities, &arguments, 1_000)
    }

    /// Only the policies whose scope takes the action count, by its name or by its group, and
    /// with an approval among them the others count twice.
    #[test]
    fn what_a_decision_counts() {
        let call = || json!({"x": "a".repeat(36), "y": "b".repeat(936)});
        let like = "when { context.input.x like \"*\" };";
        for (scope, counts) in [
            ("action", true),
            ("action == Action::\"s/t\"", true),
            ("action == Action::\"s/u\"", false),
            ("action in Action::\"invoke\"", true),
            ("action in [Action::\"s/u\", Action::\"invoke\"]", true),
            ("action in [Action::\"s/u\", Action::\"s/v\"]", false),
        ] {
            let policy = |when: &str| format!("permit(principal, {scope}, resource) {when}");
            let cost = at(&policy(like), &[], "s/t", call());
            let without = at(&policy(";"), &[], "s/t", call());
            assert_eq!(cost - without, if counts { 2 * 100 } else { 0 }, "{scope}");
            assert_eq!(without > 0, counts && scope != "action", "{scope}");
        }
        let two = "@id(\"policy0\") permit(principal, action, resource) when { context.input.x like \"*\" };
                   @id(\"policy1\") forbid(principal, action, resource) when { context.input.y like \"*\" };";
        assert_eq!(at(two, &[], "s/t", call()), 2 * 100 + 2 * 1_000);
        assert_eq!(
            at(two, &["policy1"], "s/t", call()),
            2 * 2 * 100 + 2 * 1_000
        );
        // An argument that is not there has no size, and all of them have their names.
        assert_eq!(at(two, &[], "s/t", json!({"x": 1})), 2 * 64);
        let all = "permit(principal, action, resource) when { context.input == context };";
        let size = 64 + (1 + 100) + (1 + 1_000);
        assert_eq!(at(all, &[], "s/t", call()), 2 * (size + size + 1_000));
    }

    /// The list screen counts the policies that take the tool's action, how often each reads
    /// `context`, what they compare beside the arguments, and nothing for the arguments.
    #[test]
    fn what_the_list_screen_counts() {
        let action = EntityUid::from_str("Action::\"s/t\"").unwrap();
        let above = EntityUid::from_str("Action::\"invoke\"").unwrap();
        let screened = |text: &str, rest: u64| {
            let set = PolicySet::from_str(text).unwrap();
            PolicyCosts::of(&set, &BTreeSet::new()).of_screened(&action, &above, rest)
        };
        let policy =
            |scope: &str, when: &str| format!("permit(principal, {scope}, resource) {when};");
        // For each unit of the rest: six times for the tool, once for each part whose value holds it
        // (`context`, `context.chain`, `context.chain.depth`), and what the policy reads.
        for (when, of_rest) in [
            ("", 0),
            ("when { principal.id == \"a\" }", 2),
            ("when { context.input.x like \"*secret*\" }", 1),
            (
                "when { context.chain.depth > 1 && context has input }",
                3 + 1,
            ),
            ("when { context.chain.agents.containsAny([\"a\"]) }", 3 + 8),
            // A record holds what its members do, and so may what is read of it.
            (
                "when { {a: User::\"a\".b, z: context.input.x}.z }",
                1 + 1 + 1 + 1,
            ),
            (
                "when { {a: User::\"a\".b, c: User::\"a\".b}.a }",
                1 + 1 + 2 + 2,
            ),
        ] {
            // A scope that names an action reads it.
            for (scope, takes) in [
                ("action", Some(0)),
                ("action == Action::\"s/t\"", Some(1)),
                ("action in Action::\"invoke\"", Some(1)),
                ("action == Action::\"s/u\"", None),
            ] {
                let text = policy(scope, when);
                let grows = screened(&text, 11_000) - screened(&text, 1_000);
                let of_rest = 6 + takes.map_or(0, |scope| scope + of_rest);
                assert_eq!(grows, of_rest * 10_000, "{text}");
            }
        }
        // Each policy, and each part of one that takes the tool: `context has x` is two, `&&` one.
        let none = screened("", 0);
        let other = policy("action == Action::\"s/u\"", "");
        assert_eq!(none, 20_000);
        assert_eq!(screened(&other, 0), 20_000 + 1_000 + 600);
        let parts = |n: usize| {
            policy(
                "action",
                &format!("when {{ {} }}", ["context has x"; 40][..n].join(" && ")),
            )
        };
        assert_eq!(
            screened(&parts(40), 0) - screened(&parts(30), 0),
            3 * 10 * (100 + 4 * 64)
        );
        assert_eq!(
            screened(&policy("action", "when { context has x }"), u64::MAX),
            u64::MAX
        );
        // A record of small sets: `[1]` three times in it, then the record, then what is read.
        let record = "when { {a: [1], b: [1], c: [1], z: context.input.x}.a == [1] }";
        let sets = "when { {a: [1, 1], b: [1], c: [1], z: context.input.x}.a == [1] }";
        let (record, sets) = (policy("action", record), policy("action", sets));
        // One more number, of 65: a part, and four copies (in its set, in the record, in what is
        // read of it). It is compared, and its set of two is put together.
        assert_eq!(
            screened(&sets, 0) - screened(&record, 0),
            100 + 4 * 4 * 65 + 2 * 65 + 4 * (130 - 65)
        );
        // Each action that a scope names, of the tool or not.
        let named = |n: usize| {
            let actions = vec!["Action::\"s/u\""; n].join(", ");
            screened(&policy(&format!("action in [{actions}]"), ""), 0)
        };
        assert_eq!(named(30) - named(20), 10 * 600);
        // Counting by itself: the tool, each policy, each part of all of them.
        let counting = |text: &str| {
            let set = PolicySet::from_str(text).unwrap();
            PolicyCosts::of(&set, &BTreeSet::new()).of_counting()
        };
        assert_eq!(counting(""), 5_000);
        assert_eq!(counting(&parts(40)) - counting(&parts(30)), 3 * 10 * 10);
        let other = policy("action == Action::\"s/u\"", "");
        assert_eq!(
            counting(&(other.clone() + &other)) - counting(&other),
            50 + 10 * 7
        );
    }

    #[test]
    fn a_size_counts_every_value_name_and_byte() {
        let node = NODE;
        for (value, size) in [
            (json!(null), node),
            (json!(1.5e300), node),
            (json!("\u{448}a"), node + 3),
            (json!([]), node),
            (json!([1, "ab"]), 3 * node + 2),
            (json!({"abc": {"d": [true]}}), 4 * node + 4),
        ] {
            assert_eq!(size_of(&value), size, "{value}");
        }
        assert!(json!(f64::MIN_POSITIVE).to_string().len() < 64);
        assert!(json!(-f64::MAX).to_string().len() < 64);
    }

    /// For the list screen each list and object in the claims of a user adds 192.
    #[test]
    fn what_nested_claims_add_to_a_list() {
        let of = |claims: Value| {
            screened_beside_size(&claims.as_object().unwrap().clone().into_iter().collect())
        };
        assert_eq!(of(json!({"a": "x", "b": 1, "c": null, "d": true})), 0);
        assert_eq!(of(json!({"a": []})), 192);
        assert_eq!(of(json!({"a": [[1], {"b": {}}], "c": {}})), 5 * 192);
    }

    /// Nothing wraps: a cost past what a number holds is the largest one.
    #[test]
    fn sums_and_products_saturate() {
        let half = Terms {
            fixed: u64::MAX / 2 + 1,
            arguments: u64::MAX / 2 + 1,
            argument: BTreeMap::from([("x".to_owned(), u64::MAX / 2 + 1)]),
            rest: u64::MAX / 2 + 1,
        };
        for most in [half.clone().plus(half.clone()), half.clone().times(3)] {
            assert_eq!(
                (most.fixed, most.arguments, most.argument["x"], most.rest),
                (u64::MAX, u64::MAX, u64::MAX, u64::MAX)
            );
        }
        // Each term alone, times a size, and then their sum.
        let one = |cost: Terms| {
            Arc::new(PolicyCost {
                id: "p".into(),
                actions: Actions::Any,
                cost,
                copied: Copied::default(),
            })
        };
        let parts = [
            Terms::fixed(half.fixed),
            Terms::rest().times(half.rest),
            Terms::arguments().times(half.arguments),
            Terms::argument("x").times(half.argument["x"]),
        ];
        let action = EntityUid::from_str("Action::\"a\"").unwrap();
        let arguments = BTreeMap::from([("x".to_owned(), json!("a"))]);
        let at = |policies: Vec<Arc<PolicyCost>>| {
            PolicyCosts(policies).at(&action, &Entities::empty(), &arguments, 1_000)
        };
        for (i, part) in parts.into_iter().enumerate() {
            let alone = at(vec![one(part.clone())]);
            assert!(alone >= half.fixed, "{i}");
            assert_eq!(at(vec![one(part.clone()), one(part)]), u64::MAX, "{i}");
        }
    }

    #[test]
    fn the_heaviest_policy() {
        let of = |policies: &str| {
            let set = PolicySet::from_str(policies).unwrap();
            let costs = PolicyCosts::of(&set, &BTreeSet::new());
            costs.heaviest().map(|h| (h.policy_id, h.units_per_byte))
        };
        let p = |when: &str| format!("permit(principal, action, resource) when {{ {when} }};");
        assert_eq!(of(""), None);
        assert_eq!(of(&p("principal.id like \"*\"")), None);
        let one = p("context.input.x like \"*\" && context.input.y like \"*a*\"");
        assert_eq!(of(&one), Some(("policy0".into(), 4)));
        // Every argument may be the whole of the arguments, but not two of them at once.
        let two = one.clone() + &p("context.input == context.input.x");
        assert_eq!(of(&two), Some(("policy0".into(), 4)));
        let three = two + &p("context.input == context.input.x && context.input.z like \"*\"");
        assert_eq!(of(&three), Some(("policy0".into(), 4)));
        let four = one + &p("context.input == context.input.x && context.input.x like \"*\"");
        assert_eq!(of(&four), Some(("policy1".into(), 6)));
    }

    /// The policies of one file or of one block of a guide.
    fn shipped() -> Vec<(String, String)> {
        fn files(dir: &std::path::Path, extension: &str, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, extension, out);
                } else if path.extension().is_some_and(|e| e == extension) {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap();
        let name = |path: &std::path::Path| path.strip_prefix(&root).unwrap().display().to_string();
        let mut policies = Vec::new();
        for dir in [
            "config",
            "examples",
            "evaluation",
            "crates/attenuo-policy/policies",
        ] {
            let mut found = Vec::new();
            files(&root.join(dir), "cedar", &mut found);
            assert!(!found.is_empty(), "{dir}");
            policies.extend(found.iter().map(|path| (name(path), read(path))));
        }
        let mut guides = Vec::new();
        files(&root.join("docs/guides"), "md", &mut guides);
        for path in guides {
            let text = read(&path);
            for (i, block) in text.split("\n```cedar\n").enumerate().skip(1) {
                let block = block.split("\n```").next().unwrap();
                policies.push((format!("{} block {i}", name(&path)), block.to_owned()));
            }
        }
        policies
    }

    /// Every policy file of the repository and every policy of the guides, on a call whose
    /// arguments are as large as the default limit of a body, in the one argument that costs
    /// most, stays far under the bound.
    #[test]
    fn the_policies_the_repository_ships_are_far_under_the_bound() {
        const BODY: u64 = 4 << 20;
        let policies = shipped();
        assert!(policies.len() >= 35, "{}", policies.len());
        let mut costs = Vec::new();
        for (name, text) in policies {
            let set = PolicySet::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            // As the engine names them.
            let set = crate::apply_id_annotations(&set).unwrap();
            let approvals = crate::approval_obligations(&set).unwrap();
            // As if every policy took the action, whoever calls and whatever the tool is.
            let all = PolicyCosts::of(&set, &approvals);
            let sum = all
                .0
                .iter()
                .fold(Terms::default(), |sum, p| sum.plus(p.cost.clone()));
            let of_one = sum.argument.values().copied().max().unwrap_or(0);
            let cost = (sum.arguments + of_one) * BODY + sum.rest * 100_000 + sum.fixed;
            // A list of 300 tools, each screened with a session id and without, for a user and a
            // chain of 4,000 bytes.
            let taken: Vec<_> = all.0.iter().map(Arc::as_ref).collect();
            let list = 2 * 300 * all.screened(&taken, 4_000);
            println!("{list:>12} units to screen a list: {name}");
            assert!(list < MAX_POLICY_COST, "{list} {name}");
            costs.push((cost, name));
        }
        costs.sort();
        for (cost, name) in costs.iter().rev().take(3) {
            println!("{cost:>12} units: {name}");
        }
        assert!(costs[costs.len() - 1].0 < MAX_POLICY_COST / 2, "{costs:?}");
    }
}
