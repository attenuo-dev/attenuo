//! What a piece of work was admitted to act as (ADR-0037 section 2; plan PR 7b): set for the
//! thread that runs it, and checked before it acts.
//!
//! The gate admits a request in the (term, epoch) the node serves and runs the handler, and
//! the body of its answer, inside [`Scope::Term`] of that pair; a job timer does the same for
//! each run; the takeover reload runs inside [`Scope::Takeover`]; the server's own threads
//! (notice delivery, approval expiry, the checkpoint sink, the audit export, the DPoP
//! liveness beat) run each unit of their work inside [`Scope::Term`] of the term it began in
//! ([`super::Workers`]), as a request does. The scope goes
//! with the work onto the blocking pool ([`crate::telemetry::Carry`]).
//!
//! On Postgres the stores check it before every write and fenced read
//! ([`attenuo_audit::FenceScope`], which the scope sets): a request admitted in term 1 that
//! reaches a store after the node lost the lead and took it back in term 3 is refused there,
//! before the reload of term 3 or after it, and so is work with no scope at all. So a path
//! that forgets its scope fails closed. The server reads it too: an open stream's re-check
//! answers `not_leader` when its term is not the one served ([`admitted_term`]).

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Who acts (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// A request or a job admitted while the node served `epoch` in `term`.
    Term {
        /// The node's term.
        term: u64,
        /// The epoch of that term.
        epoch: u64,
    },
    /// Attempt `attempt` of the takeover reload of `epoch` in `term`, before the node serves
    /// it: the work of an attempt that failed acts in no later one.
    Takeover {
        /// The node's term.
        term: u64,
        /// The epoch taken over.
        epoch: u64,
        /// The attempt (each takeover reload has its own number).
        attempt: u64,
    },
}

thread_local! {
    static SCOPE: Cell<Option<Scope>> = const { Cell::new(None) };
}

impl Scope {
    /// The scope of this thread, if any.
    pub fn current() -> Option<Self> {
        SCOPE.with(Cell::get)
    }

    /// Run `f` on this thread under `scope` (`None`: under none); the scope before comes back
    /// after, also when `f` panics.
    pub fn run<R>(scope: Option<Self>, f: impl FnOnce() -> R) -> R {
        struct Restore(Option<Scope>);
        impl Drop for Restore {
            fn drop(&mut self) {
                SCOPE.with(|s| s.set(self.0));
            }
        }
        let _restore = Restore(SCOPE.with(|s| s.replace(scope)));
        #[cfg(feature = "postgres")]
        {
            let fence = scope.map(|s| match s {
                Scope::Term { term, epoch } => attenuo_audit::FenceScope::Term { term, epoch },
                Scope::Takeover {
                    term,
                    epoch,
                    attempt,
                } => attenuo_audit::FenceScope::Takeover {
                    term,
                    epoch,
                    attempt,
                },
            });
            match fence {
                Some(fs) => fs.run(f),
                None => attenuo_audit::FenceScope::without(f),
            }
        }
        #[cfg(not(feature = "postgres"))]
        f()
    }
}

/// The (term, epoch) of this thread's [`Scope::Term`], if that is its scope.
pub fn admitted_term() -> Option<(u64, u64)> {
    match Scope::current() {
        Some(Scope::Term { term, epoch }) => Some((term, epoch)),
        _ => None,
    }
}

/// A future that runs every poll under a scope.
pub struct Scoped<F> {
    scope: Option<Scope>,
    inner: Pin<Box<F>>,
}

impl<F: Future> Future for Scoped<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let scope = self.scope;
        let inner = self.inner.as_mut();
        Scope::run(scope, || inner.poll(cx))
    }
}

/// `fut`, each poll of it under `scope`.
pub fn scoped<F: Future>(scope: Option<Scope>, fut: F) -> Scoped<F> {
    Scoped {
        scope,
        inner: Box::pin(fut),
    }
}

/// A response body whose every poll runs under a scope: the frames of a stream are made
/// (and its re-checks run) as the request that opened it was admitted.
pub struct ScopedBody {
    scope: Option<Scope>,
    inner: axum::body::Body,
}

impl ScopedBody {
    /// `inner`, polled under `scope`.
    pub fn wrap(scope: Option<Scope>, inner: axum::body::Body) -> axum::body::Body {
        axum::body::Body::new(Self { scope, inner })
    }
}

impl http_body::Body for ScopedBody {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let scope = self.scope;
        let inner = Pin::new(&mut self.inner);
        Scope::run(scope, || inner.poll_frame(cx))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_is_set_for_its_run_and_restored_after() {
        assert_eq!(Scope::current(), None);
        let t = Scope::Term { term: 2, epoch: 5 };
        Scope::run(Some(t), || {
            assert_eq!(admitted_term(), Some((2, 5)));
            Scope::run(None, || assert_eq!(Scope::current(), None));
            assert_eq!(Scope::current(), Some(t));
            let r = std::panic::catch_unwind(|| {
                Scope::run(Some(Scope::Term { term: 9, epoch: 9 }), || panic!("x"))
            });
            assert!(r.is_err());
            assert_eq!(Scope::current(), Some(t));
        });
        assert_eq!(Scope::current(), None);
    }

    #[tokio::test]
    async fn a_scoped_future_and_body_poll_under_their_scope() {
        let t = Scope::Term { term: 1, epoch: 1 };
        let seen = scoped(Some(t), async {
            tokio::task::yield_now().await;
            admitted_term()
        })
        .await;
        assert_eq!(seen, Some((1, 1)));
        assert_eq!(Scope::current(), None);
        let stream = futures_util::stream::poll_fn(|_| {
            Poll::Ready(Some(Ok::<_, std::io::Error>(axum::body::Bytes::from(
                format!("{:?}", admitted_term()),
            ))))
        });
        let body = ScopedBody::wrap(Some(t), axum::body::Body::from_stream(stream));
        let mut body = std::pin::pin!(body);
        let frame = std::future::poll_fn(|cx| http_body::Body::poll_frame(body.as_mut(), cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap(), "Some((1, 1))");
    }
}
