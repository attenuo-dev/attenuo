//! The policy engine in force, swapped whole on a reload (audit findings A-7 and A-8).

use std::sync::Arc;

use attenuo_policy::PolicyEngine;

use crate::in_force::{Changing, InForce};

/// The policy engine in force. A decision takes one [`snapshot`](Self::snapshot) and runs
/// every stage on it; a reload compiles a new engine with no lock held
/// ([`PolicyEngine::with_policies_reloaded`]) and swaps it in (`swap`). The lock is
/// held only to copy or replace the pointer, so a reload never holds up a decision for
/// longer than that, and a decision never sees two policy sets.
///
/// The engine is in an [`InForce`] cell: only a change checked by the node's term may swap it.
#[derive(Debug)]
pub struct SharedPolicy {
    current: InForce<PolicyEngine>,
}

impl SharedPolicy {
    /// Put `engine` in force.
    pub fn new(engine: PolicyEngine) -> Self {
        Self {
            current: InForce::new(Arc::new(engine)),
        }
    }

    /// The engine in force now. It stays usable, unchanged, after a later swap.
    pub fn snapshot(&self) -> Arc<PolicyEngine> {
        self.current.snapshot()
    }

    /// Put `engine` in force and return the engine it replaces. Decisions that took a
    /// snapshot before finish on the old engine.
    pub(crate) fn swap(
        &self,
        engine: Arc<PolicyEngine>,
        changing: &Changing<'_>,
    ) -> Arc<PolicyEngine> {
        self.current.replace(changing, engine)
    }
}

impl From<PolicyEngine> for SharedPolicy {
    fn from(engine: PolicyEngine) -> Self {
        Self::new(engine)
    }
}
