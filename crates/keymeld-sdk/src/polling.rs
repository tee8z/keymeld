use crate::config::PollingConfig;
use crate::error::SdkError;
use std::future::Future;

pub(crate) enum PollResult<T> {
    Ready(T),
    Pending,
}

pub(crate) async fn poll_until<T, F, Fut>(
    config: &PollingConfig,
    mut poll_fn: F,
) -> Result<T, SdkError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<PollResult<T>, SdkError>>,
{
    let mut delay = config.initial_delay;

    for attempt in 1..=config.max_attempts {
        match poll_fn().await? {
            PollResult::Ready(result) => return Ok(result),
            PollResult::Pending => {
                if attempt >= config.max_attempts {
                    break;
                }

                let jitter_range = (delay.as_millis() as f64 * config.jitter) as u64;
                let jitter = if jitter_range > 0 {
                    random_u64() % jitter_range
                } else {
                    0
                };
                let sleep_duration = delay + std::time::Duration::from_millis(jitter);

                sleep(sleep_duration).await;

                let next_delay_ms = (delay.as_millis() as f64 * config.backoff_multiplier) as u64;
                delay = std::time::Duration::from_millis(next_delay_ms).min(config.max_delay);
            }
        }
    }

    Err(SdkError::Internal(format!(
        "Polling timed out after {} attempts",
        config.max_attempts
    )))
}

#[cfg(not(target_arch = "wasm32"))]
async fn sleep(duration: std::time::Duration) {
    tokio::time::sleep(duration).await;
}

#[cfg(target_arch = "wasm32")]
async fn sleep(duration: std::time::Duration) {
    gloo_timers::future::TimeoutFuture::new(duration.as_millis() as u32).await;
}

#[cfg(not(target_arch = "wasm32"))]
fn random_u64() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    RandomState::new().build_hasher().finish()
}

#[cfg(target_arch = "wasm32")]
fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    // getrandom uses crypto.getRandomValues() in browser which should never fail
    if getrandom::getrandom(&mut bytes).is_err() {
        return 0; // Fall back to no jitter if random fails
    }
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn test_poll_immediate_success() {
        let config = PollingConfig {
            max_attempts: 10,
            initial_delay: std::time::Duration::from_millis(10),
            max_delay: std::time::Duration::from_millis(100),
            backoff_multiplier: 1.5,
            jitter: 0.0,
        };

        let result = poll_until(&config, || async { Ok(PollResult::Ready(42)) }).await;
        assert_eq!(result.unwrap(), 42);
    }

    #[tokio::test]
    async fn test_poll_eventual_success() {
        let config = PollingConfig {
            max_attempts: 10,
            initial_delay: std::time::Duration::from_millis(10),
            max_delay: std::time::Duration::from_millis(100),
            backoff_multiplier: 1.5,
            jitter: 0.0,
        };

        let counter = AtomicU32::new(0);

        let result = poll_until(&config, || {
            let count = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if count >= 3 {
                    Ok(PollResult::Ready("success"))
                } else {
                    Ok(PollResult::Pending)
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), "success");
        assert!(counter.load(Ordering::SeqCst) >= 4);
    }

    #[tokio::test]
    async fn test_poll_timeout() {
        let config = PollingConfig {
            max_attempts: 3,
            initial_delay: std::time::Duration::from_millis(10),
            max_delay: std::time::Duration::from_millis(100),
            backoff_multiplier: 1.5,
            jitter: 0.0,
        };

        let result: Result<(), SdkError> =
            poll_until(&config, || async { Ok(PollResult::Pending) }).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn test_poll_short_circuits_on_error() {
        use crate::error::ApiError;

        let config = PollingConfig {
            max_attempts: 10,
            initial_delay: std::time::Duration::from_millis(5),
            max_delay: std::time::Duration::from_millis(20),
            backoff_multiplier: 2.0,
            jitter: 0.0,
        };

        let attempts = AtomicU32::new(0);
        let result: Result<(), SdkError> = poll_until(&config, || {
            let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                if n == 2 {
                    Err(SdkError::Api(ApiError::HttpError {
                        status: 500,
                        message: "boom".into(),
                    }))
                } else {
                    Ok(PollResult::Pending)
                }
            }
        })
        .await;

        assert!(matches!(
            result,
            Err(SdkError::Api(ApiError::HttpError { status: 500, .. }))
        ));
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_poll_caps_backoff_delay_at_max_delay() {
        let config = PollingConfig {
            max_attempts: 5,
            initial_delay: std::time::Duration::from_millis(5),
            max_delay: std::time::Duration::from_millis(10),
            backoff_multiplier: 100.0,
            jitter: 0.0,
        };

        let start = std::time::Instant::now();
        let attempts = AtomicU32::new(0);
        let result: Result<(), SdkError> = poll_until(&config, || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Ok(PollResult::Pending) }
        })
        .await;

        let elapsed = start.elapsed();
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 5);
        // Without max_delay cap, delays would be 5 + 500 + 50_000 + ... ms (>50s).
        // With max_delay = 10ms, 4 sleeps take ~35ms (generous ceiling for CI scheduling).
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "backoff exceeded max_delay cap: {elapsed:?}"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_random_u64_produces_nontrivial_values() {
        let samples: Vec<u64> = (0..8).map(|_| random_u64()).collect();
        assert!(samples.iter().any(|&v| v > 1));
        assert!(samples.windows(2).any(|w| w[0] != w[1]));
    }

    #[tokio::test]
    async fn test_sleep_waits_for_duration() {
        let start = std::time::Instant::now();
        sleep(std::time::Duration::from_millis(25)).await;
        assert!(start.elapsed() >= std::time::Duration::from_millis(20));
    }

    #[tokio::test]
    async fn test_poll_backoff_grows_multiplicatively() {
        let config = PollingConfig {
            max_attempts: 4,
            initial_delay: std::time::Duration::from_millis(20),
            max_delay: std::time::Duration::from_millis(200),
            backoff_multiplier: 2.0,
            jitter: 0.0,
        };

        let start = std::time::Instant::now();
        let result: Result<(), SdkError> =
            poll_until(&config, || async { Ok(PollResult::Pending) }).await;
        let elapsed = start.elapsed();

        assert!(result.is_err());
        // Delays: 20 + 40 + 80 = 140ms (+ would be 66ms, / would be 35ms).
        assert!(
            elapsed >= std::time::Duration::from_millis(110),
            "expected multiplicative backoff >= 110ms, got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn test_poll_zero_initial_delay_has_zero_jitter_range() {
        let config = PollingConfig {
            max_attempts: 7,
            initial_delay: std::time::Duration::from_millis(0),
            max_delay: std::time::Duration::from_millis(500),
            backoff_multiplier: 1.0,
            jitter: 500.0,
        };

        let result = tokio::time::timeout(
            std::time::Duration::from_millis(80),
            poll_until(&config, || async { Ok(PollResult::Pending::<()>) }),
        )
        .await;
        // With `*`, jitter_range = 0.0 * 500.0 = 0ms so 6 sleeps finish immediately.
        // With `+`, jitter_range = 500ms so 6 sleeps far exceed 80ms.
        assert!(
            result.is_ok(),
            "zero initial delay should not produce nonzero jitter"
        );
    }

    #[tokio::test]
    async fn test_poll_applies_bounded_additive_jitter() {
        let config = PollingConfig {
            max_attempts: 16,
            initial_delay: std::time::Duration::from_millis(2),
            max_delay: std::time::Duration::from_millis(2),
            backoff_multiplier: 1.0,
            jitter: 10.0,
        };

        let start = std::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            poll_until(&config, || async { Ok(PollResult::Pending::<()>) }),
        )
        .await
        .expect("jitter must stay bounded by modulo");
        let elapsed = start.elapsed();

        assert!(result.is_err());
        // 15 sleeps of 2ms + Uniform(0..20)ms -> mean ~172ms (vs 30ms with no jitter).
        assert!(
            elapsed >= std::time::Duration::from_millis(70),
            "expected positive additive jitter >= 70ms, got {elapsed:?}"
        );
    }
}
