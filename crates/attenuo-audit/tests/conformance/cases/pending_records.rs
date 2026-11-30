//! Plan item 12: pending records, Postgres only (ADR-0037 section 5), written in PR 6.
//!
//! What the case will assert: pending rows are drained in id order before the batch; they are
//! drained with no traffic within the writer's timer; at the bound, slack-eligible rows pass
//! the others; a refund and a grant refused at the bound change nothing. It needs
//! `Cap::PendingRecords`, which no backend has yet, so every backend skips it, as `skips.rs`
//! lists. A backend that gains the capability runs this body and fails until PR 6 writes it.

use crate::factory::Factory;

pub fn placeholder(f: &dyn Factory) {
    panic!(
        "{} has pending records, but the case is not written yet (PR 6 of the ADR-0037 plan)",
        f.name()
    );
}
