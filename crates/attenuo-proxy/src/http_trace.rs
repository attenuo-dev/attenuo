//! The span every `TraceLayer` in attenuo opens per HTTP request.
//!
//! tower-http's default `make_span_with` records the full request URI, query string included,
//! so with `RUST_LOG=tower_http=debug` a request such as `GET /admin/audit?subject=...` wrote
//! the subject (or any other query-string filter) to the log, and would hand it to a trace
//! exporter as it is (SR-90). [`request_span`] records the route template instead, the same
//! label the HTTP metrics use, and never the URI.
//!
//! tower-http's default `on_failure` writes an `error` line for every `5xx` answer, at the pace
//! of whoever sends the requests (one with no credential, while a dependency is down).
//! [`BoundedOnFailure`] writes the first of each kind of failure (each status, or a failed
//! response) in a minute at `error` level, with how many were left out since the last, and the
//! rest at `debug` level.

use std::time::{Duration, Instant};

use attenuo_core::log_limit::LogLimit;
use axum::extract::MatchedPath;
use axum::http::Request;
use tower_http::classify::ServerErrorsFailureClass;
use tower_http::trace::OnFailure;

/// The route recorded for a request that matched no route. A fixed string, never the path.
pub const UNMATCHED_ROUTE: &str = "unmatched";

/// The `request` span for one HTTP request: `method`, `route` and `version`.
///
/// `route` is the template of the matched route (`/admin/audit`, `/mcp/{server}`) from
/// axum's [`MatchedPath`], or [`UNMATCHED_ROUTE`] when no route matched. The URI, its path and
/// its query string are never recorded (SR-90). The span keeps tower-http's name, level
/// (`DEBUG`) and target (`tower_http::trace::make_span`), so existing `RUST_LOG` filters
/// select it as before.
///
/// Use it as `TraceLayer::new_for_http().make_span_with(request_span)`, added with
/// `Router::layer` so that the matched path is already set when the span is made.
pub fn request_span<B>(req: &Request<B>) -> tracing::Span {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or(UNMATCHED_ROUTE, MatchedPath::as_str);
    tracing::debug_span!(
        target: "tower_http::trace::make_span",
        "request",
        method = %req.method(),
        route = %route,
        version = ?req.version(),
    )
}

/// The window of [`BoundedOnFailure`], shared by every listener of the process.
static FAILURE_LOG: LogLimit = LogLimit::new(Duration::from_secs(60));

/// The `on_failure` of every `TraceLayer` in attenuo: tower-http's `response failed` line,
/// bounded to one `error` line per kind of failure (a status, or a failed response) and minute,
/// with `suppressed`, the lines left out since; the rest are `debug` lines. Use it as
/// `TraceLayer::new_for_http().make_span_with(request_span).on_failure(BoundedOnFailure)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoundedOnFailure;

impl OnFailure<ServerErrorsFailureClass> for BoundedOnFailure {
    fn on_failure(
        &mut self,
        class: ServerErrorsFailureClass,
        latency: Duration,
        span: &tracing::Span,
    ) {
        failure_line(&FAILURE_LOG, Instant::now(), &class, latency, span);
    }
}

/// Write the `response failed` line of `class` at `now`: `error` level when `limit` admits its
/// kind, `debug` level otherwise. The key is the status, or `error` for a failed response, so
/// the set of keys is small and holds no text of the request.
fn failure_line(
    limit: &LogLimit,
    now: Instant,
    class: &ServerErrorsFailureClass,
    latency: Duration,
    span: &tracing::Span,
) {
    let key = match class {
        ServerErrorsFailureClass::StatusCode(status) => status.as_u16().to_string(),
        ServerErrorsFailureClass::Error(_) => "error".to_owned(),
    };
    let latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
    match limit.allow_at(&key, now) {
        Some(suppressed) => tracing::error!(
            target: "tower_http::trace::on_failure",
            parent: span,
            classification = %class,
            latency_ms,
            suppressed,
            "response failed"
        ),
        None => tracing::debug!(
            target: "tower_http::trace::on_failure",
            parent: span,
            classification = %class,
            latency_ms,
            "response failed"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The lines at `level` that say `response failed`.
    fn lines(buf: &Buf, level: &str) -> Vec<String> {
        String::from_utf8(buf.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|l| l.contains(level) && l.contains("response failed"))
            .map(str::to_owned)
            .collect()
    }

    /// One `error` line per status (or failed response) and minute, with the count left out
    /// on the next; a new kind of failure gets its own line at once; the rest are `debug`.
    #[test]
    fn failure_lines_are_bounded_per_kind() {
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let limit = LogLimit::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let status = |code: u16| {
            ServerErrorsFailureClass::StatusCode(axum::http::StatusCode::from_u16(code).unwrap())
        };
        let span = tracing::Span::none();
        let ms = Duration::from_millis(3);
        // A dispatcher that lives as long as the process keeps tracing's cached interest in
        // this test's events (as in the IdP tests).
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        tracing::subscriber::with_default(sub, || {
            for i in 0..5 {
                failure_line(&limit, t0 + Duration::from_secs(i), &status(503), ms, &span);
            }
            failure_line(&limit, t0 + Duration::from_secs(5), &status(500), ms, &span);
            let failed = ServerErrorsFailureClass::Error("broken".into());
            failure_line(&limit, t0 + Duration::from_secs(6), &failed, ms, &span);
            failure_line(&limit, t0 + Duration::from_secs(7), &failed, ms, &span);
            failure_line(
                &limit,
                t0 + Duration::from_secs(60),
                &status(503),
                ms,
                &span,
            );
        });
        let errors = lines(&buf, "ERROR");
        assert_eq!(errors.len(), 4, "{errors:#?}");
        assert!(errors[0].contains("503") && errors[0].contains("suppressed=0"));
        assert!(errors[1].contains("500"), "{}", errors[1]);
        assert!(errors[2].contains("broken"), "{}", errors[2]);
        assert!(
            errors[3].contains("503") && errors[3].contains("suppressed=4"),
            "{}",
            errors[3]
        );
        assert_eq!(lines(&buf, "DEBUG").len(), 5);
    }
}
