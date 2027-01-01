//! What a checkpoint signer's passes answered for the default chain, and the callers who wait for
//! one of them. Both stores' signers keep one, under the lock of their own flags, so the rules are
//! the same on SQLite and on Postgres. The tenants' chains have theirs in [`crate::chain_book`].
//!
//! A caller is answered by the first pass, of those that began after it asked, that has an answer
//! for the chain. A later pass can end before the caller has read that answer, and can have another
//! one: it does not change it.

use std::collections::BTreeMap;

/// The callers who wait for the same pass, and what the first pass that met them answered.
#[derive(Debug)]
struct Callers<E> {
    count: usize,
    answer: Option<Result<(), E>>,
}

/// See the module docs. `E` is the store's own error of a pass.
#[derive(Debug)]
pub(crate) struct PassAnswers<E> {
    /// The newest pass that answered: every pass but one in which the chain waits for its keys.
    newest: u64,
    /// What the signer counts as its state: what that pass answered, or why none will run.
    last: Option<Result<(), E>>,
    /// Who waits, by the first pass that may answer them.
    callers: BTreeMap<u64, Callers<E>>,
}

impl<E> Default for PassAnswers<E> {
    fn default() -> Self {
        Self {
            newest: 0,
            last: None,
            callers: BTreeMap::new(),
        }
    }
}

impl<E: Clone> PassAnswers<E> {
    /// A caller waits for pass `want`, which did not begin yet, or a later one. It reads its
    /// [`answer`](Self::answer), and says when it [leaves](Self::leave).
    pub(crate) fn ask(&mut self, want: u64) {
        let none = Callers {
            count: 0,
            answer: None,
        };
        self.callers.entry(want).or_insert(none).count += 1;
    }

    /// The answer for the callers who [asked](Self::ask) for pass `want` or a later one.
    pub(crate) fn answer(&self, want: u64) -> Option<Result<(), E>> {
        self.callers.get(&want)?.answer.clone()
    }

    /// A caller who asked for pass `want` waits no more. What it asked for is still done.
    pub(crate) fn leave(&mut self, want: u64) {
        if let Some(same) = self.callers.get_mut(&want) {
            same.count -= 1;
            if same.count == 0 {
                self.callers.remove(&want);
            }
        }
    }

    /// Pass `pass` ended with `result`.
    pub(crate) fn answered(&mut self, pass: u64, result: Result<(), E>) {
        for (_, met) in self.callers.range_mut(..=pass) {
            met.answer.get_or_insert_with(|| result.clone());
        }
        self.newest = pass;
        self.last = Some(result);
    }

    /// What pass `pass` found owed is signed now. A pass after it can have failed meanwhile, and
    /// answered: that stays.
    pub(crate) fn answered_in_part(&mut self, pass: u64) {
        if pass > self.newest {
            self.answered(pass, Ok(()));
        }
    }

    /// No pass will run, for the reason `error`.
    pub(crate) fn never_runs(&mut self, error: E) {
        self.last = Some(Err(error));
    }

    /// What the newest pass with an answer said.
    pub(crate) fn last(&self) -> Option<&Result<(), E>> {
        self.last.as_ref()
    }

    /// Tests: whether anything is kept of a caller.
    #[cfg(test)]
    pub(crate) fn has_callers(&self) -> bool {
        !self.callers.is_empty()
    }
}

/// What a test has a caller do, given the pass it waits for.
#[cfg(any(test, all(feature = "testing", feature = "postgres")))]
type Then = Box<dyn FnOnce(u64) + Send>;

/// Tests: what the next caller does once it has asked for a pass and before it looks for its
/// answer, with no lock held.
#[cfg(any(test, all(feature = "testing", feature = "postgres")))]
#[derive(Default)]
pub(crate) struct OnceAsked(std::sync::Mutex<Option<Then>>);

#[cfg(any(test, all(feature = "testing", feature = "postgres")))]
impl std::fmt::Debug for OnceAsked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnceAsked")
    }
}

#[cfg(any(test, all(feature = "testing", feature = "postgres")))]
impl OnceAsked {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Then>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn set(&self, then: impl FnOnce(u64) + Send + 'static) {
        *self.slot() = Some(Box::new(then));
    }

    pub(crate) fn take(&self) -> Option<Then> {
        self.slot().take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Answers = PassAnswers<&'static str>;

    /// A caller keeps the answer of the first pass that met it, whatever the next ones say; one
    /// who asked later has the answer of a later pass.
    #[test]
    fn a_later_pass_changes_no_answer() {
        for (first, then) in [(Ok(()), Err("down")), (Err("down"), Ok(()))] {
            let mut a = Answers::default();
            a.ask(2);
            a.answered(1, then);
            assert_eq!(a.answer(2), None, "pass 1 began before the caller asked");
            a.answered(2, first);
            a.ask(3);
            a.answered(3, then);
            assert_eq!((a.answer(2), a.answer(3)), (Some(first), Some(then)));
            assert_eq!(a.last(), Some(&then));
        }
    }

    /// A pass answers those who asked for an earlier one that had no answer.
    #[test]
    fn a_pass_answers_those_an_earlier_one_did_not() {
        let mut a = Answers::default();
        a.ask(1);
        a.ask(2);
        a.ask(4);
        a.answered(3, Err("down"));
        let down = Some(Err("down"));
        assert_eq!((a.answer(1), a.answer(2), a.answer(4)), (down, down, None));
    }

    /// Those who wait for the same pass are kept until the last of them leaves.
    #[test]
    fn nothing_is_kept_of_a_caller_who_left() {
        let mut a = Answers::default();
        a.ask(1);
        a.ask(1);
        a.leave(1);
        a.answered(1, Ok(()));
        assert_eq!(a.answer(1), Some(Ok(())));
        a.leave(1);
        assert!(!a.has_callers());
        a.ask(2);
        a.leave(2);
        assert!(!a.has_callers());
    }

    /// What a pass found owed is answered when it is signed, but for a later answer.
    #[test]
    fn a_part_that_is_signed_takes_no_later_answer_back() {
        let mut a = Answers::default();
        a.ask(2);
        a.answered(3, Err("down"));
        a.ask(4);
        a.ask(5);
        a.answered_in_part(2);
        assert_eq!((a.answer(2), a.answer(4)), (Some(Err("down")), None));
        assert_eq!(a.last(), Some(&Err("down")));
        a.answered_in_part(4);
        assert_eq!((a.answer(4), a.answer(5)), (Some(Ok(())), None));
        assert_eq!((a.answer(2), a.last()), (Some(Err("down")), Some(&Ok(()))));
    }
}
