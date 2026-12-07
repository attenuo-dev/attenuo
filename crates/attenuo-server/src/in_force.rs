//! The cells that hold what a node enforces from memory: the policy set, the operators, the
//! agents and PEPs, the issuer keys, the loaded policies' digest and the TLS certificate
//! (ADR-0037 section 2; round four of the PR 7b-1 review).
//!
//! Anyone may read a cell. Its lock is private to this module, and the only way to write it
//! takes a `Changing` proof, which only `Leadership::change_memory` makes (after its term
//! check, under its lock), the put back of a failed takeover
//! (`Leadership::put_back_memory`), and `Changing::unshared`, from the only handle to a state
//! that does not serve yet (`AppState::install_tenancy`). So the compiler, not a reading of
//! the sources, holds every change of what the node enforces to the term check: a new setter
//! that writes a cell outside `change_memory` does not build. The test that reads the sources stays as a second
//! line (`every_change_of_what_the_node_enforces_checks_the_term`).
//!
//! The audit log's checkpoint signer and trusted keys are not in such a cell: they live in
//! the audit crate, whose trait cannot name the server's proof. Their changes are checked by
//! that test only.

use std::sync::{Arc, PoisonError, RwLock};

pub(crate) use crate::cluster::Changing;

/// One set in force: read by anyone, written only with a `Changing` proof (made only where
/// the node checks that the work may change what it enforces).
pub struct InForce<T> {
    current: RwLock<Arc<T>>,
}

impl<T> std::fmt::Debug for InForce<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InForce").finish_non_exhaustive()
    }
}

impl<T> InForce<T> {
    /// A cell that holds `value`.
    pub fn new(value: Arc<T>) -> Self {
        Self {
            current: RwLock::new(value),
        }
    }

    /// What is in force now. A reader keeps it as long as it likes; a change puts a new one
    /// in for later readers.
    pub fn snapshot(&self) -> Arc<T> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Run `f` on what is in force, with no change between: a change waits for it to end.
    ///
    /// # Errors
    ///
    /// When a change panicked while it held the cell (its value may be half made).
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, Poisoned> {
        let current = self.current.read().map_err(|_| Poisoned)?;
        Ok(f(&current))
    }

    /// Put `value` in force; returns what it replaces.
    pub(crate) fn replace(&self, changing: &Changing<'_>, value: Arc<T>) -> Arc<T> {
        self.update(changing, |current| std::mem::replace(current, value))
    }

    /// Change what is in force with `f`, no reader between.
    pub(crate) fn update<R>(&self, _: &Changing<'_>, f: impl FnOnce(&mut Arc<T>) -> R) -> R {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        f(&mut current)
    }
}

/// A change panicked while it held a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Poisoned;

impl<T: Default> Default for InForce<T> {
    fn default() -> Self {
        Self::new(Arc::default())
    }
}
