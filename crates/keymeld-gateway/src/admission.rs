use crate::config::RateLimitConfig;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderName, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(crate) struct AdmissionLimiter {
    config: RateLimitConfig,
    client_address: ClientAddress,
    buckets: Mutex<Buckets>,
}

/// Resolves a request's client IP: the TCP peer, or the configured header when
/// the peer is a trusted proxy. Admission and request logging share it.
pub(crate) struct ClientAddress {
    trusted_proxy_ips: Vec<IpAddr>,
    client_ip_header: Option<HeaderName>,
}

impl ClientAddress {
    pub(crate) fn new(config: &RateLimitConfig) -> anyhow::Result<Self> {
        Ok(Self {
            trusted_proxy_ips: config
                .trusted_proxy_ips
                .iter()
                .map(|ip| ip.to_canonical())
                .collect(),
            client_ip_header: config
                .client_ip_header
                .as_ref()
                .map(|name| HeaderName::from_bytes(name.as_bytes()))
                .transpose()?,
        })
    }

    pub(crate) fn peer(request: &Request) -> Option<IpAddr> {
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip().to_canonical())
    }

    pub(crate) fn is_trusted_proxy(&self, peer: IpAddr) -> bool {
        self.trusted_proxy_ips.contains(&peer)
    }

    pub(crate) fn client_ip(&self, request: &Request) -> Result<IpAddr, StatusCode> {
        let peer = Self::peer(request).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        if self.is_trusted_proxy(peer) {
            if let Some(header) = &self.client_ip_header {
                // Trust one overwritten address only. Forwarded chains and duplicate
                // headers are ambiguous, even when the immediate peer is trusted.
                let mut values = request.headers().get_all(header).iter();
                let value = values.next().ok_or(StatusCode::BAD_REQUEST)?;
                if values.next().is_some() {
                    return Err(StatusCode::BAD_REQUEST);
                }
                return value
                    .to_str()
                    .ok()
                    .and_then(|value| value.parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical())
                    .ok_or(StatusCode::BAD_REQUEST);
            }
        }
        Ok(peer)
    }
}

struct Buckets {
    global: Bucket,
    clients: HashMap<IpAddr, Bucket>,
    next_cleanup: Instant,
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    fn new(burst: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(burst),
            updated: now,
        }
    }

    fn available(&self, burst: u32, rate: u32, now: Instant) -> f64 {
        (self.tokens + now.duration_since(self.updated).as_secs_f64() * f64::from(rate))
            .min(f64::from(burst))
    }

    fn refill(&mut self, burst: u32, rate: u32, now: Instant) -> Duration {
        self.tokens = self.available(burst, rate, now);
        self.updated = now;
        Duration::from_secs_f64(((1.0 - self.tokens) / f64::from(rate)).max(0.0))
    }
}

impl AdmissionLimiter {
    pub(crate) fn new(config: &RateLimitConfig) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let now = Instant::now();
        Ok(Arc::new(Self {
            config: config.clone(),
            client_address: ClientAddress::new(config)?,
            buckets: Mutex::new(Buckets {
                global: Bucket::new(config.global_burst, now),
                clients: HashMap::new(),
                next_cleanup: now,
            }),
        }))
    }

    fn admit(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        // Never hold this lock while reading a body or awaiting enclave work.
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // Concurrent requests can acquire this lock in a different order from
        // their timestamps. Never move a bucket's refill clock backwards.
        let now = now.max(buckets.global.updated);
        let global_wait = buckets.global.refill(
            self.config.global_burst,
            self.config.global_requests_per_second,
            now,
        );
        if !global_wait.is_zero() {
            return Err(global_wait);
        }

        if now >= buckets.next_cleanup {
            // A fully replenished bucket can be removed without granting extra
            // capacity. Cleanup is throttled so fresh identities cannot force
            // an O(max_tracked_ips) scan on every rejected request.
            buckets.clients.retain(|_, bucket| {
                bucket.available(
                    self.config.per_ip_burst,
                    self.config.per_ip_requests_per_second,
                    now,
                ) < f64::from(self.config.per_ip_burst)
            });
            buckets.next_cleanup = now + Duration::from_secs(1);
        }

        if !buckets.clients.contains_key(&ip)
            && buckets.clients.len() >= self.config.max_tracked_ips
        {
            // Do not evict depleted buckets: rotating addresses must not reset
            // an existing client's budget or grow gateway memory without bound.
            return Err(Duration::from_secs(1));
        }
        let client = buckets
            .clients
            .entry(ip)
            .or_insert_with(|| Bucket::new(self.config.per_ip_burst, now));
        let client_wait = client.refill(
            self.config.per_ip_burst,
            self.config.per_ip_requests_per_second,
            now,
        );
        if !client_wait.is_zero() {
            return Err(client_wait);
        }
        client.tokens -= 1.0;
        buckets.global.tokens -= 1.0;
        Ok(())
    }
}

pub(crate) async fn limit_admission(
    State(limiter): State<Arc<AdmissionLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    // Polling stays available while creation, registration, approvals, key
    // changes, signing and fresh enclave attestation share admission budgets.
    let attestation_request = request.uri().path().ends_with("/public-key")
        || request.uri().path().ends_with("/capabilities");
    if matches!(request.method(), &Method::GET | &Method::HEAD) && !attestation_request
        || request.method() == Method::OPTIONS
    {
        return next.run(request).await;
    }
    let ip = match limiter.client_address.client_ip(&request) {
        Ok(ip) => ip,
        Err(status) => return status.into_response(),
    };
    if let Err(wait) = limiter.admit(ip, Instant::now()) {
        let retry_after = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.max(1).to_string())],
            Json(serde_json::json!({
                "error_code": "rate_limited",
                "message": "Gateway admission capacity exceeded; retry after the indicated delay"
            })),
        )
            .into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_budget_cannot_be_bypassed_by_rotating_peers() {
        let limiter = AdmissionLimiter::new(&RateLimitConfig {
            global_burst: 2,
            global_requests_per_second: 1,
            ..Default::default()
        })
        .unwrap();
        let now = Instant::now();
        assert!(limiter.admit("192.0.2.1".parse().unwrap(), now).is_ok());
        assert!(limiter.admit("192.0.2.2".parse().unwrap(), now).is_ok());
        assert!(limiter.admit("192.0.2.3".parse().unwrap(), now).is_err());
        assert!(limiter
            .admit("192.0.2.3".parse().unwrap(), now + Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn peer_storage_is_bounded_without_resetting_exhausted_budgets() {
        let limiter = AdmissionLimiter::new(&RateLimitConfig {
            per_ip_burst: 1,
            per_ip_requests_per_second: 1,
            max_tracked_ips: 1,
            ..Default::default()
        })
        .unwrap();
        let now = Instant::now();
        let first = "192.0.2.1".parse().unwrap();
        let second = "192.0.2.2".parse().unwrap();
        assert!(limiter.admit(first, now).is_ok());
        assert!(limiter.admit(second, now).is_err());
        assert!(limiter.admit(first, now).is_err());
        assert_eq!(limiter.buckets.lock().unwrap().clients.len(), 1);
        assert!(limiter.admit(second, now + Duration::from_secs(1)).is_ok());
        assert_eq!(limiter.buckets.lock().unwrap().clients.len(), 1);
    }

    #[test]
    fn bucket_refill_divides_deficit_by_rate_and_cleanup_retains_partially_refilled_clients() {
        let limiter = AdmissionLimiter::new(&RateLimitConfig {
            per_ip_burst: 2,
            per_ip_requests_per_second: 1,
            global_burst: 10,
            global_requests_per_second: 10,
            max_tracked_ips: 8,
            ..Default::default()
        })
        .unwrap();
        let t0 = Instant::now();
        let mut bucket = Bucket {
            tokens: 0.0,
            updated: t0,
        };
        // (1.0 - 0.0) / 2.0 = 0.5s (multiplication would produce 2.0s)
        assert_eq!(bucket.refill(2, 2, t0), Duration::from_millis(500));

        let ip1: IpAddr = "192.0.2.10".parse().unwrap();
        let ip2: IpAddr = "192.0.2.11".parse().unwrap();

        assert!(limiter.admit(ip1, t0).is_ok());
        assert!(limiter.admit(ip1, t0).is_ok());
        assert_eq!(
            limiter.buckets.lock().unwrap().next_cleanup,
            t0 + Duration::from_secs(1)
        );

        // At t0 + 1.1s, cleanup runs: ip1 has 1.1 tokens (< burst 2.0) and MUST be retained.
        let t1 = t0 + Duration::from_millis(1100);
        assert!(limiter.admit(ip2, t1).is_ok());
        assert!(limiter.buckets.lock().unwrap().clients.contains_key(&ip1));
        assert!(limiter.admit(ip1, t1).is_ok());
        assert!(limiter.admit(ip1, t1).is_err());
    }

    #[tokio::test]
    async fn limit_admission_retry_after_rounds_up_fractional_seconds_and_preserves_exact_seconds()
    {
        use axum::{middleware, routing::post, Router};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn post_and_read_retry_after(limiter: Arc<AdmissionLimiter>) -> String {
            let app = Router::new()
                .route("/test", post(|| async { StatusCode::OK }))
                .route_layer(middleware::from_fn_with_state(limiter, limit_admission));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await;
            });

            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"POST /test HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).await.unwrap();
            handle.abort();

            assert!(
                buf.starts_with("HTTP/1.1 429 "),
                "unexpected response: {buf}"
            );
            buf.lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("retry-after")
                        .then(|| value.trim().to_string())
                })
                .expect("missing retry-after header")
        }

        // Case 1: wait has as_secs() == 1 and subsec_nanos() > 0 (~1.5s) -> Retry-After must be "2"
        let limiter_frac = AdmissionLimiter::new(&RateLimitConfig {
            global_burst: 1,
            global_requests_per_second: 1,
            ..Default::default()
        })
        .unwrap();
        {
            let mut buckets = limiter_frac.buckets.lock().unwrap();
            buckets.global.tokens = -0.5;
            buckets.global.updated = Instant::now();
        }
        assert_eq!(post_and_read_retry_after(limiter_frac).await, "2");

        // Case 2: wait is exact Duration::from_secs(1) (subsec_nanos == 0) via max_tracked_ips -> Retry-After must be "1"
        let limiter_exact = AdmissionLimiter::new(&RateLimitConfig {
            per_ip_burst: 1,
            per_ip_requests_per_second: 1,
            global_burst: 10,
            global_requests_per_second: 10,
            max_tracked_ips: 1,
            ..Default::default()
        })
        .unwrap();
        limiter_exact
            .admit("198.51.100.1".parse().unwrap(), Instant::now())
            .unwrap();
        assert_eq!(post_and_read_retry_after(limiter_exact).await, "1");
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;
        use std::net::Ipv4Addr;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            #[test]
            fn single_ip_burst_never_exceeds_min_of_per_ip_and_global_burst(
                per_ip_burst in 1u32..=20u32,
                global_burst in 1u32..=25u32,
                per_ip_rate in 1u32..=20u32,
                global_rate in 1u32..=25u32,
                idle_secs in 0u64..=60u64,
            ) {
                let limiter = AdmissionLimiter::new(&RateLimitConfig {
                    per_ip_burst,
                    per_ip_requests_per_second: per_ip_rate,
                    global_burst,
                    global_requests_per_second: global_rate,
                    max_tracked_ips: 64,
                    trusted_proxy_ips: vec![],
                    client_ip_header: None,
                })
                .unwrap();

                let t0 = Instant::now();
                let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
                let expected = per_ip_burst.min(global_burst);

                for _ in 0..expected {
                    prop_assert!(limiter.admit(ip, t0).is_ok());
                }
                let rejected = limiter.admit(ip, t0);
                prop_assert!(rejected.is_err());
                prop_assert!(!rejected.unwrap_err().is_zero());

                // After advancing clock by a huge idle gap, refill is capped at burst (never exceeds it).
                let t_later = t0 + Duration::from_secs(idle_secs.saturating_add(120));
                for _ in 0..expected {
                    prop_assert!(limiter.admit(ip, t_later).is_ok());
                }
                prop_assert!(limiter.admit(ip, t_later).is_err());
            }

            #[test]
            fn rotating_peers_respect_global_burst_and_max_tracked_ips(
                per_ip_burst in 1u32..=10u32,
                global_burst in 1u32..=20u32,
                max_tracked_ips in 1usize..=10usize,
                attempts in 1usize..=40usize,
            ) {
                let limiter = AdmissionLimiter::new(&RateLimitConfig {
                    per_ip_burst,
                    per_ip_requests_per_second: 1,
                    global_burst,
                    global_requests_per_second: 1,
                    max_tracked_ips,
                    trusted_proxy_ips: vec![],
                    client_ip_header: None,
                })
                .unwrap();

                let now = Instant::now();
                let mut admitted = 0u32;
                for i in 0..attempts {
                    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i % 250) as u8));
                    if limiter.admit(ip, now).is_ok() {
                        admitted += 1;
                    }
                    let tracked = limiter.buckets.lock().unwrap().clients.len();
                    prop_assert!(tracked <= max_tracked_ips);
                }
                prop_assert!(admitted <= global_burst);
            }

            #[test]
            fn refill_admits_after_full_token_recovery_and_never_moves_clock_backwards(
                rate in 1u32..=10u32,
                burst in 1u32..=8u32,
            ) {
                let limiter = AdmissionLimiter::new(&RateLimitConfig {
                    per_ip_burst: burst,
                    per_ip_requests_per_second: rate,
                    global_burst: burst,
                    global_requests_per_second: rate,
                    max_tracked_ips: 16,
                    trusted_proxy_ips: vec![],
                    client_ip_header: None,
                })
                .unwrap();

                let t0 = Instant::now();
                let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
                for _ in 0..burst {
                    prop_assert!(limiter.admit(ip, t0).is_ok());
                }
                prop_assert!(limiter.admit(ip, t0).is_err());

                // Advancing by 1 second replenishes `rate` tokens, clamped to `burst`.
                let t1 = t0 + Duration::from_secs(1);
                let expected_refill = rate.min(burst);
                for _ in 0..expected_refill {
                    prop_assert!(limiter.admit(ip, t1).is_ok());
                }
                prop_assert!(limiter.admit(ip, t1).is_err());

                // Out-of-order earlier timestamp t0 must not grant tokens or panic.
                prop_assert!(limiter.admit(ip, t0).is_err());
            }
        }
    }
}
