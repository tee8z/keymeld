use axum::{
    extract::{MatchedPath, State},
    http::Request,
    middleware::Next,
    response::IntoResponse,
};
use std::time::{Duration, Instant};

use crate::handlers::AppState;

/// Requests slower than this are logged as WARN.
const SLOW_REQUEST: Duration = Duration::from_secs(1);
/// Confidential requests wait on an enclave round trip, which normally takes
/// about a second, so only flag ones well past that.
const SLOW_CONFIDENTIAL_REQUEST: Duration = Duration::from_secs(5);

fn slow_threshold(path: &str) -> Duration {
    if path == "/api/v1/confidential" {
        SLOW_CONFIDENTIAL_REQUEST
    } else {
        SLOW_REQUEST
    }
}

pub async fn metrics_middleware(
    State(state): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> impl IntoResponse {
    let start = Instant::now();
    let method = req.method().to_string();
    let matched = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched_path| matched_path.as_str().to_string());
    let path = matched
        .clone()
        .unwrap_or_else(|| req.uri().path().to_string());

    let response = next.run(req).await;
    let status_code = response.status().as_u16();
    let duration = start.elapsed();

    state
        .metrics
        .record_api_request(&path, &method, status_code);
    // Unmatched paths share one label so probes cannot grow the histogram.
    state.metrics.record_api_request_duration(
        matched.as_deref().unwrap_or("unmatched"),
        &method,
        duration,
    );

    if duration > slow_threshold(&path) {
        tracing::warn!(
            path = %path,
            method = %method,
            status_code = status_code,
            duration_seconds = duration.as_secs_f64(),
            "Slow API request detected"
        );
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidential_relay_has_a_longer_slow_threshold() {
        assert_eq!(
            slow_threshold("/api/v1/confidential"),
            SLOW_CONFIDENTIAL_REQUEST
        );
        assert_eq!(slow_threshold("/api/v1/enclaves"), SLOW_REQUEST);
        assert!(Duration::from_millis(1130) < slow_threshold("/api/v1/confidential"));
    }

    #[tokio::test]
    async fn metrics_middleware_warns_only_when_request_exceeds_slow_threshold() {
        use crate::{
            config::{DatabaseConfig, GatewayLimits},
            database::Database,
            enclave::{channel::ChannelCredentials, EnclaveConfig, EnclaveManager},
            handlers::NonceCache,
            metrics::Metrics,
        };
        use axum::{http::StatusCode, middleware, routing::get, Router};
        use keymeld_core::managed_socket::{config::TimeoutConfig, transport::SocketConnector};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        struct WarnCounter(Arc<AtomicUsize>);
        impl tracing::Subscriber for WarnCounter {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&DatabaseConfig {
            path: dir
                .path()
                .join("middleware.sqlite")
                .to_string_lossy()
                .into_owned(),
            max_connections: 5,
            connection_timeout_secs: 5,
            idle_timeout_secs: Some(60),
            enable_wal_mode: Some(true),
        })
        .await
        .unwrap();
        let creds = ChannelCredentials::dangerous_trust_unattested_enclaves([42; 32]).unwrap();
        let manager = EnclaveManager::new_with_credentials(
            vec![EnclaveConfig {
                id: 1,
                cid: 3,
                port: 9,
                connector: SocketConnector::tcp("127.0.0.1", 9),
            }],
            TimeoutConfig::default(),
            Arc::new(creds),
        )
        .unwrap();
        let state = AppState {
            db,
            enclave_manager: Arc::new(manager),
            metrics: Arc::new(Metrics),
            gateway_limits: GatewayLimits::default(),
            nonce_cache: NonceCache::new(),
            escrow_capabilities: Default::default(),
        };

        let warns = Arc::new(AtomicUsize::new(0));
        let _guard = tracing::subscriber::set_default(WarnCounter(warns.clone()));

        let app = Router::new()
            .route("/fast", get(|| async { StatusCode::OK }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(1050)).await;
                    StatusCode::OK
                }),
            )
            .layer(middleware::from_fn_with_state(state, metrics_middleware));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        async fn get_path(addr: std::net::SocketAddr, path: &str) {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).await.unwrap();
            assert!(buf.starts_with("HTTP/1.1 200 "), "unexpected: {buf}");
        }

        get_path(addr, "/fast").await;
        assert_eq!(warns.load(Ordering::SeqCst), 0);

        get_path(addr, "/slow").await;
        assert_eq!(warns.load(Ordering::SeqCst), 1);

        server.abort();
    }
}
