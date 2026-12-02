//! The server's own threads (notice delivery and approval expiry, the checkpoint sink, the
//! audit export, the DPoP liveness beat) and the terms they act in (ADR-0037 section 2; plan
//! PR 7b-2b).
//!
//! Each unit of their work is admitted in one term, as a request is: [`Workers::scope`] gives
//! [`Scope::Term`] of the (term, epoch) the node serves when the unit begins, and the unit runs
//! under it. On Postgres the stores refuse every statement of that unit once the node no
//! longer serves that very pair, and the worker asks [`Workers::still`] before anything it
//! does outside a store (a webhook request, a delivery to a receiver). A worker keys what it
//! keeps in memory on the term it was taken in: at a new term it drops what an earlier term
//! queued, or reads it again, and rebuilds its queue from the database.
//!
//! A gate not yet bound to the node's leadership admits nothing (fail closed). On SQLite and in
//! memory the node is the only one: it serves one term for good, and nothing changes.

use std::sync::{Arc, OnceLock, Weak};

use super::{Leadership, Scope};

/// The admission of the server's own threads (see the module docs). Cheap to clone.
#[derive(Clone, Default)]
pub struct Workers(Arc<OnceLock<Weak<Leadership>>>);

impl std::fmt::Debug for Workers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workers")
            .field("term", &self.term())
            .finish()
    }
}

impl Workers {
    /// A gate that admits nothing until [`bind`](Self::bind).
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit work in the terms `leadership` serves. The first call wins.
    pub fn bind(&self, leadership: &Arc<Leadership>) {
        let _ = self.0.set(Arc::downgrade(leadership));
    }

    /// A gate bound to `leadership` (tests).
    #[doc(hidden)]
    pub fn of(leadership: &Arc<Leadership>) -> Self {
        let w = Self::new();
        w.bind(leadership);
        w
    }

    /// The (term, epoch) the node serves now, `None` when it does not serve (or the gate is not
    /// bound, or the node is gone).
    pub fn term(&self) -> Option<(u64, u64)> {
        self.0.get()?.upgrade()?.serving()
    }

    /// The scope a unit of work that begins now runs under: [`Scope::Term`] of the pair served,
    /// `None` when the node does not serve.
    pub fn scope(&self) -> Option<Scope> {
        self.term().map(|(term, epoch)| Scope::Term { term, epoch })
    }

    /// Whether work admitted in `term` may still act: the node serves that very pair.
    pub fn still(&self, term: (u64, u64)) -> bool {
        self.term() == Some(term)
    }

    /// Whether the node leads with a lease (Postgres), where terms change; `false` on the only
    /// node and on an unbound gate.
    pub fn has_lease(&self) -> bool {
        self.0
            .get()
            .and_then(Weak::upgrade)
            .is_some_and(|l| l.has_lease())
    }
}

/// The term of a [`Scope::Term`], if that is what `scope` is.
pub fn term_of(scope: Option<Scope>) -> Option<(u64, u64)> {
    match scope {
        Some(Scope::Term { term, epoch }) => Some((term, epoch)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unbound_gate_admits_nothing_and_a_bound_one_follows_the_term() {
        let w = Workers::new();
        assert_eq!(w.scope(), None);
        let l = Arc::new(Leadership::manual(Some(3)));
        // Not ready yet: the takeover of the term has not run.
        w.bind(&l);
        assert_eq!(w.term(), None);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(l.ensure_ready());
        let t = w.term().expect("serves");
        assert_eq!(
            w.scope(),
            Some(Scope::Term {
                term: t.0,
                epoch: 3
            })
        );
        assert!(w.still(t));
        // The node loses the lead and takes it back: a new term, the old one is not served.
        l.set_serving(None);
        assert!(!w.still(t));
        l.set_serving(Some(3));
        rt.block_on(l.ensure_ready());
        let t2 = w.term().expect("serves again");
        assert_ne!(t, t2);
        assert!(!w.still(t));
        drop(l);
        assert_eq!(w.term(), None, "a gate whose node is gone admits nothing");
        let single = Arc::new(Leadership::single());
        assert_eq!(Workers::of(&single).term(), Some((1, 0)));
        assert!(!Workers::of(&single).has_lease());
    }

    /// Every one of the server's own threads goes through admission: its file takes a
    /// [`Workers`] gate, runs its work under the scope the gate gives ([`Scope::run`] or
    /// `scoped`), and (where it sends anything off the node) asks [`Workers::still`] first.
    /// No thread runs under a scope that names no term: there is no such scope.
    #[test]
    fn every_worker_goes_through_admission() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        // (file, sends off the node)
        const WORKERS: &[(&str, bool)] = &[
            ("notify.rs", true),
            ("sink.rs", true),
            ("audit_export/mod.rs", true),
            ("dpop.rs", false),
        ];
        for (file, sends) in WORKERS {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            let code = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
            let code: String = code
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(code.contains("Workers"), "{file}: no Workers gate");
            assert!(
                code.contains(".scope()") || code.contains("Scope::Term {"),
                "{file}: no scope taken from the gate"
            );
            assert!(
                code.contains("Scope::run(") || code.contains("scoped("),
                "{file}: work not run under its scope"
            );
            if *sends {
                assert!(code.contains(".still("), "{file}: sends with no term check");
            }
        }
        // The wiring: on a node with a lease the DPoP heartbeat gets the gate. The only
        // heartbeat started without one is the SQLite restart fence's (one node, one term).
        let state = include_str!("../state.rs");
        let leader = state
            .split("\nfn leader_liveness(")
            .nth(1)
            .and_then(|r| r.split("\n}\n").next())
            .expect("state.rs: no leader_liveness");
        let spawn = leader
            .split("LivenessHeartbeat::spawn(")
            .nth(1)
            .and_then(|r| r.split(".context(").next())
            .expect("leader_liveness starts no heartbeat");
        assert!(
            spawn.contains("Some(gate"),
            "the leader's DPoP heartbeat is not gated: {spawn}"
        );
        let ungated: Vec<&str> = state
            .split("\nfn ")
            .filter(|f| f.contains("LivenessHeartbeat::spawn(") && !f.contains("Some(gate"))
            .map(|f| f.split('(').next().unwrap_or(f))
            .collect();
        assert_eq!(ungated, ["restart_fence"], "ungated DPoP heartbeats");
        let scope = include_str!("scope.rs");
        let variants = scope
            .split("pub enum Scope {")
            .nth(1)
            .and_then(|r| r.split("\n}").next())
            .unwrap();
        assert!(
            !variants.contains("Serving"),
            "a scope that names no term is back"
        );
    }
}
