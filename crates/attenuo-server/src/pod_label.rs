//! `[store] pod_label`: the leader marks its own Kubernetes pod (ADR-0037 section 2,
//! "Probes and routing"; plan PR 11).
//!
//! A node sets the label `attenuo.dev/role` on its own pod to `leader` while `/leaderz` would
//! answer 200 (it holds the lease, its takeover is done, and with DPoP on its fence has
//! passed), and to `standby` otherwise, so a Service that selects `attenuo.dev/role=leader`
//! sends traffic to the leader only. It patches its own pod only: the pod's name and
//! namespace come from `POD_NAME` and `POD_NAMESPACE` (the chart sets them from the downward
//! API), and the service account token mounted in the pod, with the cluster's CA, is the
//! credential. The chart's opt-in Role grants `patch` on pods, nothing else.
//!
//! The label is a routing hint, never the fence: a node that does not lead answers every
//! leader-only route with `503 not_leader` whatever its label says. A leader that is cut off
//! from the API server keeps its old label until it can patch again (a standby's label then
//! still says `standby`, so the Service has no endpoint, or two endpoints of which one answers
//! `503`). The loop looks every half second, patches on every change, and patches again every
//! 30 seconds, so a label changed by hand is put back. At a stop the node marks itself
//! `standby` once, best effort.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::AppState;

/// The label key.
pub const LABEL: &str = "attenuo.dev/role";

/// How often the loop looks at the node's role.
const LOOK_EVERY: Duration = Duration::from_millis(500);

/// How often the label is patched again although nothing changed.
const REASSERT_EVERY: Duration = Duration::from_secs(30);

/// The deadline of one patch.
const PATCH_TIMEOUT: Duration = Duration::from_secs(5);

const TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

/// Where the pod is and how to reach the API server.
#[derive(Debug, Clone)]
pub struct Target {
    /// `https://<host>:<port>` of the API server (or a test's own server).
    pub api: String,
    /// The pod's namespace.
    pub namespace: String,
    /// The pod's name.
    pub pod: String,
    /// The service account token, read again for each patch (Kubernetes rotates it).
    pub token_path: PathBuf,
    /// The API server's CA; `None` only for a test's plain HTTP server.
    pub ca_path: Option<PathBuf>,
}

impl Target {
    /// From the pod's environment: `POD_NAME`, `POD_NAMESPACE`, `KUBERNETES_SERVICE_HOST`,
    /// `KUBERNETES_SERVICE_PORT`, and the mounted service account files.
    ///
    /// # Errors
    ///
    /// A variable is missing or empty.
    pub fn from_env(var: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let need = |name: &str| {
            var(name).filter(|v| !v.is_empty()).ok_or_else(|| {
                anyhow::anyhow!(
                    "[store] pod_label = true needs the environment variable {name} (the chart \
                     sets POD_NAME and POD_NAMESPACE from the downward API; Kubernetes sets \
                     KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT)"
                )
            })
        };
        let host = need("KUBERNETES_SERVICE_HOST")?;
        let port = need("KUBERNETES_SERVICE_PORT")?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        Ok(Self {
            api: format!("https://{host}:{port}"),
            namespace: need("POD_NAMESPACE")?,
            pod: need("POD_NAME")?,
            token_path: TOKEN_PATH.into(),
            ca_path: Some(CA_PATH.into()),
        })
    }

    fn url(&self) -> String {
        format!(
            "{}/api/v1/namespaces/{}/pods/{}",
            self.api.trim_end_matches('/'),
            self.namespace,
            self.pod
        )
    }
}

/// Patches the label of one pod.
pub struct Labeller {
    target: Target,
    client: reqwest::Client,
}

impl Labeller {
    /// A labeller of `target`.
    ///
    /// # Errors
    ///
    /// The CA file cannot be read, or the client cannot be built.
    pub fn new(target: Target) -> anyhow::Result<Self> {
        let mut builder = attenuo_tls::http_client_builder(attenuo_tls::Peer::Kubernetes)
            .timeout(PATCH_TIMEOUT)
            .connect_timeout(PATCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            // The API server is reached directly, never through a forward proxy.
            .no_proxy();
        if let Some(ca) = &target.ca_path {
            let roots = crate::idp::jwks::read_ca_pem(ca).map_err(|e| {
                anyhow::anyhow!("[store] pod_label: the cluster CA {}: {e}", ca.display())
            })?;
            builder = roots
                .into_iter()
                .fold(builder.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let client = builder
            .build()
            .map_err(|e| anyhow::anyhow!("[store] pod_label: the HTTP client: {e}"))?;
        Ok(Self { target, client })
    }

    /// Set the label to `leader` or `standby`.
    ///
    /// # Errors
    ///
    /// The token cannot be read, or the API server did not answer 2xx (its status only; the
    /// answer's body is not shown, nor the token).
    pub async fn set(&self, leader: bool) -> anyhow::Result<()> {
        let token = std::fs::read_to_string(&self.target.token_path).map_err(|e| {
            anyhow::anyhow!(
                "the service account token {}: {e}",
                self.target.token_path.display()
            )
        })?;
        let value = if leader { "leader" } else { "standby" };
        let body = serde_json::json!({ "metadata": { "labels": { LABEL: value } } });
        let resp = self
            .client
            .patch(self.target.url())
            .bearer_auth(token.trim())
            .header("content-type", "application/merge-patch+json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("{}", crate::idp::jwks::error_chain(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("the API server answered {status}");
        }
        Ok(())
    }
}

/// Whether the node leads and serves, as `/leaderz` decides it (after the takeover it owes).
pub(crate) async fn leads(state: &AppState) -> bool {
    state.leadership.ensure_ready().await;
    let fenced = state.leadership.has_lease()
        && state.dpop.mode() != crate::config::DpopMode::Off
        && state.dpop_fenced_until().is_some();
    state.leadership.is_serving() && !fenced
}

/// Keep the pod's label in step with [`leads`] until `stop` resolves, then mark the pod
/// `standby` once.
pub(crate) async fn run(
    state: Arc<AppState>,
    labeller: Labeller,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut set: Option<bool> = None;
    let mut since = tokio::time::Instant::now();
    loop {
        let want = leads(&state).await;
        if set != Some(want) || since.elapsed() >= REASSERT_EVERY {
            match labeller.set(want).await {
                Ok(()) => {
                    if set != Some(want) {
                        tracing::info!(
                            label = LABEL,
                            value = if want { "leader" } else { "standby" },
                            "pod label set"
                        );
                    }
                    set = Some(want);
                    since = tokio::time::Instant::now();
                    state.metrics.pod_label_patch(true);
                }
                Err(e) => {
                    // Tried again at the next look.
                    set = None;
                    state.metrics.pod_label_patch(false);
                    tracing::warn!(error = %e, "could not set the pod label");
                }
            }
        }
        tokio::select! {
            () = &mut stop => break,
            () = tokio::time::sleep(LOOK_EVERY) => {}
        }
    }
    if set != Some(false) {
        if let Err(e) = labeller.set(false).await {
            tracing::warn!(error = %e, "could not mark the pod standby at the stop");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_target_comes_from_the_pods_environment() {
        let env = |k: &str| {
            Some(
                match k {
                    "KUBERNETES_SERVICE_HOST" => "10.0.0.1",
                    "KUBERNETES_SERVICE_PORT" => "443",
                    "POD_NAMESPACE" => "attenuo",
                    "POD_NAME" => "attenuo-0",
                    _ => return None,
                }
                .to_owned(),
            )
        };
        let t = Target::from_env(env).unwrap();
        assert_eq!(
            t.url(),
            "https://10.0.0.1:443/api/v1/namespaces/attenuo/pods/attenuo-0"
        );
        let v6 = Target::from_env(|k| {
            if k == "KUBERNETES_SERVICE_HOST" {
                Some("fd00::1".into())
            } else {
                env(k)
            }
        })
        .unwrap();
        assert!(v6.api.starts_with("https://[fd00::1]:443"), "{}", v6.api);
        for missing in ["POD_NAME", "POD_NAMESPACE", "KUBERNETES_SERVICE_HOST"] {
            let e = Target::from_env(|k| if k == missing { None } else { env(k) })
                .unwrap_err()
                .to_string();
            assert!(e.contains(missing), "{e}");
        }
    }

    /// The patch is a merge patch of the one label, on the pod's own path, with the token.
    #[tokio::test]
    async fn the_labeller_patches_its_own_pod_with_its_token() {
        use axum::{extract::Path, http::HeaderMap, routing::patch, Router};
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(String, String, String)>();
        let app = Router::new().route(
            "/api/v1/namespaces/{ns}/pods/{pod}",
            patch(
                move |Path((ns, pod)): Path<(String, String)>, h: HeaderMap, body: String| {
                    let tx = tx.clone();
                    async move {
                        let auth = h["authorization"].to_str().unwrap().to_owned();
                        let ct = h["content-type"].to_str().unwrap().to_owned();
                        let _ = tx.send((format!("{ns}/{pod}"), format!("{auth} {ct}"), body));
                        "{}"
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        let credential = format!("sa-{}", uuid::Uuid::new_v4().simple());
        std::fs::write(&token, format!("{credential}\n")).unwrap();
        let l = Labeller::new(Target {
            api: format!("http://{addr}"),
            namespace: "ns1".into(),
            pod: "attenuo-1".into(),
            token_path: token,
            ca_path: None,
        })
        .unwrap();
        l.set(true).await.unwrap();
        let (path, headers, body) = rx.recv().await.unwrap();
        assert_eq!(path, "ns1/attenuo-1");
        assert_eq!(
            headers,
            format!("Bearer {credential} application/merge-patch+json")
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"metadata": {"labels": {"attenuo.dev/role": "leader"}}})
        );
        l.set(false).await.unwrap();
        let (_, _, body) = rx.recv().await.unwrap();
        assert!(body.contains("\"standby\""), "{body}");
    }

    /// A refusal by the API server is an error that names the status only.
    #[tokio::test]
    async fn a_refused_patch_is_an_error() {
        use axum::{http::StatusCode, routing::patch, Router};
        let app = Router::new().route(
            "/api/v1/namespaces/{ns}/pods/{pod}",
            patch(|| async { (StatusCode::FORBIDDEN, "pods is forbidden") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "t").unwrap();
        let l = Labeller::new(Target {
            api: format!("http://{addr}"),
            namespace: "ns".into(),
            pod: "p".into(),
            token_path: token,
            ca_path: None,
        })
        .unwrap();
        let e = l.set(true).await.unwrap_err().to_string();
        assert!(e.contains("403"), "{e}");
        assert!(!e.contains("forbidden"), "{e}");
    }
}
