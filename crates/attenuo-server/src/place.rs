//! The place a request holds in what the server handles at once (`[limits] max_in_flight`, a
//! tenant's share of it, its admin share, the places of its revokes: [`crate::limits`]), and
//! how the work the request hands to the blocking pool holds it too.
//!
//! A request can end before its work does: the client goes away, or a deadline passes. Its
//! handler is dropped then, and what it had handed to the blocking pool runs to its end on a
//! thread of the server. That work is still the request's, so the place stays taken until both
//! are over. [`holding`] runs the request with its place where [`current`] finds it, and
//! [`crate::telemetry::Carry`], which takes the request's context to the blocking pool, takes
//! the place along.
//!
//! A task of its own (`tokio::spawn`) takes the place along when its work is wrapped in
//! [`along`]. The threat model (docs/spec/threat-model.md, "Noisy neighbours") names the work on
//! the blocking pool that a tenant's requests start without it.
//!
//! What a request takes later on, such as the room of a long body ([`crate::body_rooms`]), it
//! puts to its place with [`keep`], and it comes back with the place.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

tokio::task_local! {
    /// The place of the request being served.
    static PLACE: Arc<Place>;
}

/// Anything a request can hold: it is only kept, and dropped.
pub(crate) trait Held: Send + Sync {}

impl<T: Send + Sync> Held for T {}

/// What a request holds: given back when the last of its holders is dropped.
pub(crate) struct Place {
    _held: Box<dyn Held>,
    /// The place taken before this one, by a layer around it: held as long as this one.
    _around: Option<Arc<Place>>,
    /// What the request took since ([`keep`]).
    kept: Mutex<Vec<Box<dyn Held>>>,
}

/// Run `work`, a request, holding `held` until `work` is over and so is all it handed to the
/// blocking pool.
pub(crate) async fn holding<F: Future>(held: impl Held + 'static, work: F) -> F::Output {
    let place = Place {
        _held: Box::new(held),
        _around: current(),
        kept: Mutex::default(),
    };
    PLACE.scope(Arc::new(place), work).await
}

/// What `work` gives, and whether it had to be waited for: whether it was pending once.
pub(crate) async fn waited<F: Future>(work: F) -> (F::Output, bool) {
    let mut work = std::pin::pin!(work);
    let mut waited = false;
    let out = std::future::poll_fn(|cx| {
        let polled = work.as_mut().poll(cx);
        waited |= polled.is_pending();
        polled
    });
    (out.await, waited)
}

/// The place of the request being served, for work of it that goes on elsewhere. `None` outside
/// a request, and for one that holds no place.
pub(crate) fn current() -> Option<Arc<Place>> {
    PLACE.try_with(Arc::clone).ok()
}

/// Hold `held` for as long as the place of the request being served. Gives it back to the caller
/// outside a request, and for one that holds no place.
pub(crate) fn keep<T: Held + 'static>(held: T) -> Result<(), T> {
    let Some(place) = current() else {
        return Err(held);
    };
    let mut kept = place.kept.lock().unwrap_or_else(PoisonError::into_inner);
    kept.push(Box::new(held));
    Ok(())
}

/// `work`, holding the place of the request that calls this, for a task that goes on when the
/// request's handler is dropped.
pub(crate) fn along<F: Future>(work: F) -> impl Future<Output = F::Output> {
    along_with(current(), work)
}

/// The same with a `place` from [`current`], for a part of such a task: the rest of it holds none.
pub(crate) async fn along_with<F: Future>(place: Option<Arc<Place>>, work: F) -> F::Output {
    match place {
        Some(place) => PLACE.scope(place, work).await,
        None => work.await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::Carry;

    /// What `held` still counts besides the test's own.
    fn holders(held: &Arc<()>) -> usize {
        Arc::strong_count(held) - 1
    }

    /// Work that is queued or running keeps the place when the request is dropped, an outer
    /// place too, and gives both back at its end.
    #[tokio::test]
    async fn work_that_goes_on_keeps_every_place_of_its_request() {
        let (outer, inner) = (Arc::new(()), Arc::new(()));
        let (tx, rx) = std::sync::mpsc::channel();
        let request = holding(
            Arc::clone(&outer),
            holding(Arc::clone(&inner), async move {
                tx.send(Carry::capture()).unwrap();
                std::future::pending::<()>().await;
            }),
        );
        let request = tokio::spawn(request);
        let carry = loop {
            match rx.try_recv() {
                Ok(carry) => break carry,
                Err(_) => tokio::task::yield_now().await,
            }
        };
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!((holders(&outer), holders(&inner)), (1, 1), "queued");
        carry.run(|| assert_eq!((holders(&outer), holders(&inner)), (1, 1), "running"));
        assert_eq!((holders(&outer), holders(&inner)), (0, 0), "over");
    }

    /// A task that takes the place along holds it after its request is gone, and hands it on to
    /// its own blocking work. One of a request without a place runs all the same.
    #[tokio::test]
    async fn a_task_of_its_own_can_take_the_place_along() {
        let held = Arc::new(());
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let [task] = holding(Arc::clone(&held), async {
            let task = tokio::spawn(along(async move {
                wait.await.unwrap();
                Carry::capture()
            }));
            [task]
        })
        .await;
        assert_eq!(holders(&held), 1, "the request is over, the task is not");
        go.send(()).unwrap();
        let carry = task.await.unwrap();
        assert_eq!(holders(&held), 1, "the task is over, its work is not");
        carry.run(|| ());
        assert_eq!(holders(&held), 0);
        assert!(along(async { current().is_none() }).await);
    }

    /// What a request takes on the way comes back with its place, after the work it handed on.
    #[tokio::test]
    async fn what_is_kept_comes_back_with_the_place() {
        let (outer, inner) = (Arc::new(()), Arc::new(()));
        let carry = holding(Arc::clone(&outer), async {
            keep(Arc::clone(&inner)).unwrap();
            Carry::capture()
        })
        .await;
        assert_eq!((holders(&outer), holders(&inner)), (1, 1));
        carry.run(|| assert_eq!(holders(&inner), 1));
        assert_eq!((holders(&outer), holders(&inner)), (0, 0));
        assert!(keep(Arc::clone(&inner)).is_err(), "no request");
        assert_eq!(holders(&inner), 0);
    }

    /// Work that panics gives the place back, and a request that handed nothing on gives it back
    /// when it ends.
    #[tokio::test]
    async fn a_place_comes_back_after_a_panic_and_at_the_end_of_a_request() {
        let held = Arc::new(());
        let carry = holding(Arc::clone(&held), async { Carry::capture() }).await;
        assert_eq!(holders(&held), 1);
        let work = std::panic::AssertUnwindSafe(|| carry.run(|| panic!("the work fails")));
        assert!(std::panic::catch_unwind(work).is_err());
        assert_eq!(holders(&held), 0);

        holding(Arc::clone(&held), async { assert!(current().is_some()) }).await;
        assert_eq!(holders(&held), 0);
        assert!(current().is_none());
    }
}
