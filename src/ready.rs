//! Readiness: can this proxy currently do its job?
//!
//! `/healthz` answers "is the process up" and deliberately says nothing about
//! the controller. This module backs `/readyz`, which answers the question an
//! orchestrator or a debugging operator actually has: is every configured
//! console reachable, with a key it accepts?
//!
//! The endpoint is unauthenticated — Kubernetes probes do not carry tokens —
//! so it must not become a lever for hammering the console: results are cached
//! for a few seconds, and concurrent probes collapse onto one upstream call
//! because the cache lock is held across it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use futures_util::{stream, StreamExt, TryStreamExt};
use tokio::sync::Mutex;

use crate::upstream::Upstream;

/// How long one probe result answers for. Long enough that an unauthenticated
/// caller cannot use `/readyz` to hose the console, short enough that a probe
/// notices an outage promptly.
const CACHE_TTL: Duration = Duration::from_secs(10);
const MAX_PARALLEL_PROBES: usize = 4;

#[derive(Debug)]
pub struct Readiness {
    /// The last probe: when it ran and what it found. `Err` carries a reason
    /// meant for the *log* — the unauthenticated endpoint reports only the
    /// status.
    last: Mutex<Option<(Instant, Result<(), String>)>>,
    ttl: Duration,
}

impl Default for Readiness {
    fn default() -> Self {
        Self::with_ttl(CACHE_TTL)
    }
}

impl Readiness {
    /// The knob exists for tests; production uses [`Default`].
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            last: Mutex::new(None),
            ttl,
        }
    }

    /// Whether every controller answers. Cached; at most one probe per TTL.
    ///
    /// A probe is one `list_sites` per controller — the cheapest call the
    /// Integration API has, and one that fails for exactly the conditions
    /// worth reporting: unreachable host, refused certificate pin, rejected
    /// API key.
    pub async fn check(&self, upstreams: &HashMap<String, Upstream>) -> Result<(), String> {
        let mut last = self.last.lock().await;
        if let Some((at, result)) = &*last {
            if at.elapsed() < self.ttl {
                return result.clone();
            }
        }

        // Keep only a handful of requests in flight. A failure drops the
        // remaining futures without leaving detached tasks on the runtime.
        async fn probe((name, upstream): (&String, &Upstream)) -> Result<(), String> {
            upstream
                .probe_sites()
                .await
                .map(|_| ())
                .map_err(|error| format!("controller '{name}': {error}"))
        }
        let outcome = stream::iter(upstreams.iter().map(probe))
            .buffer_unordered(MAX_PARALLEL_PROBES)
            .try_collect::<()>()
            .await;
        if let Err(reason) = &outcome {
            // A cached failure should not produce a log entry per client.
            tracing::warn!(%reason, "readiness probe failed");
        }
        *last = Some((Instant::now(), outcome.clone()));
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ControllerConfig, TlsConfig};
    use crate::secret::Secret;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn upstream(uri: &str) -> Upstream {
        Upstream::new(
            &ControllerConfig {
                name: None,
                host: uri.to_string(),
                api_key: Secret::new("k"),
                api_key_env: None,
                tls: TlsConfig::default(),
            },
            Duration::from_secs(2),
        )
        .unwrap()
    }

    const SITES: &str = "/proxy/network/integration/v1/sites";

    #[tokio::test]
    async fn reports_ready_and_caches_the_answer() {
        let console = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(SITES))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .expect(1)
            .mount(&console)
            .await;

        let ready = Readiness::default();
        let mut upstreams = HashMap::new();
        upstreams.insert("default".to_string(), upstream(&console.uri()));

        // Ten calls, one probe: the mock's expect(1) is the assertion that an
        // unauthenticated prober cannot multiply load onto the console.
        for _ in 0..10 {
            assert!(ready.check(&upstreams).await.is_ok());
        }
    }

    #[tokio::test]
    async fn concurrent_callers_share_a_bounded_probe_of_all_consoles() {
        use tokio::sync::{mpsc, oneshot};

        // Hold each response until the test releases it. Sequential checks
        // would stall before filling the first window.
        let (started, mut next) = mpsc::unbounded_channel();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route(
            SITES,
            axum::routing::get(move || {
                let started = started.clone();
                async move {
                    let (release, wait) = oneshot::channel::<()>();
                    started.send(release).unwrap();
                    wait.await.unwrap();
                    axum::Json(json!({"data":[]}))
                }
            }),
        );
        let worker = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let controllers = (0..=MAX_PARALLEL_PROBES)
            .map(|n| (n.to_string(), upstream(&uri)))
            .collect();
        let ready = Readiness::default();
        let release = async {
            let mut first = Vec::new();
            for _ in 0..MAX_PARALLEL_PROBES {
                first.push(next.recv().await.unwrap());
            }
            assert!(next.try_recv().is_err());
            first.pop().unwrap().send(()).unwrap();
            // The final controller starts as soon as one slot is released.
            next.recv().await.unwrap().send(()).unwrap();
            for response in first {
                response.send(()).unwrap();
            }
        };
        let (a, b, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                ready.check(&controllers),
                ready.check(&controllers),
                release
            )
        })
        .await
        .unwrap();
        assert_eq!((a, b), (Ok(()), Ok(())));
        assert!(next.try_recv().is_err());
        worker.abort();
    }

    #[tokio::test]
    async fn diagnostics_accept_site_lists_and_reject_unrelated_responses() {
        let console = MockServer::start().await;
        let client = upstream(&console.uri());
        for (body, count) in [
            (json!([]), Some(0)),
            (json!({"sites":[{"_id":17},{"id":"office"}]}), Some(2)),
            (
                json!({"data":[{"name":"incomplete"},{"id":"guest"}]}),
                Some(1),
            ),
            (json!({"data":[{"name":"incomplete"}]}), None),
            (json!({"error":"private controller details"}), None),
            (json!({"data":"not a list"}), None),
        ] {
            let _fixture = Mock::given(method("GET"))
                .and(path(SITES))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount_as_scoped(&console)
                .await;
            match client.probe_sites().await {
                Ok(n) => assert_eq!(count, Some(n)),
                Err(e) => {
                    assert!(count.is_none());
                    assert_eq!(e.status(), axum::http::StatusCode::BAD_GATEWAY);
                    assert!(!e.to_string().contains("private"));
                }
            }
        }
    }

    #[tokio::test]
    async fn a_failing_controller_is_named_in_the_reason() {
        let console = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(SITES))
            .respond_with(ResponseTemplate::new(401))
            .mount(&console)
            .await;

        let ready = Readiness::default();
        let mut upstreams = HashMap::new();
        upstreams.insert("branch".to_string(), upstream(&console.uri()));

        let reason = ready.check(&upstreams).await.unwrap_err();
        assert!(reason.contains("controller 'branch'"), "{reason}");
        assert!(reason.contains("rejected the proxy's API key"), "{reason}");
    }

    #[tokio::test]
    async fn the_cache_lapses_so_recovery_is_noticed() {
        let console = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(SITES))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&console)
            .await;
        Mock::given(method("GET"))
            .and(path(SITES))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .mount(&console)
            .await;

        let ready = Readiness::with_ttl(Duration::from_millis(20));
        let mut upstreams = HashMap::new();
        upstreams.insert("default".to_string(), upstream(&console.uri()));

        assert!(ready.check(&upstreams).await.is_err());
        // Within the TTL the cached failure still answers…
        assert!(ready.check(&upstreams).await.is_err());
        // …and after it lapses the recovered console shows through.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(ready.check(&upstreams).await.is_ok());
    }
}
