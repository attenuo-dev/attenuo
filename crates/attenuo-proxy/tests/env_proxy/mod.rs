//! A forward proxy that the environment of this process names, which notes what it is asked for
//! and reaches nothing. The variables are process-wide, so a test that uses it is the only one of
//! its binary.

use std::sync::{Arc, Mutex};

use attenuo_proxy::testing::{spawn_router, Spawned};
use axum::http::{Method, StatusCode, Uri};
use axum::Router;

pub struct EnvProxy {
    seen: Arc<Mutex<Vec<String>>>,
    _server: Spawned,
}

impl EnvProxy {
    /// Start it, and name it in `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` in both spellings,
    /// with no `NO_PROXY`. Call it before any client is built.
    pub async fn start() -> Self {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notes = seen.clone();
        let server = spawn_router(Router::new().fallback(move |method: Method, uri: Uri| {
            notes.lock().unwrap().push(format!("{method} {uri}"));
            async { StatusCode::BAD_GATEWAY }
        }))
        .await
        .unwrap();
        for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            std::env::set_var(var, server.url(""));
            std::env::set_var(var.to_lowercase(), server.url(""));
        }
        // With `REQUEST_METHOD` set, reqwest takes the process for a CGI script and ignores
        // `HTTP_PROXY`.
        for var in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
            std::env::remove_var(var);
        }
        Self {
            seen,
            _server: server,
        }
    }

    /// The method and target of each request it got since the last call.
    pub fn seen(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}
