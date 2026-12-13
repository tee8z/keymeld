use crate::config::HttpConfig;
use crate::error::{ApiError, NetworkError, SdkError};
use crate::types::ErrorResponse;
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::Method;
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;

/// Returns headers to add to every outgoing request. It is called as each request
/// is built, so it can read the caller's current context, such as a request id.
pub type RequestHeaders = Arc<dyn Fn() -> Vec<(HeaderName, HeaderValue)> + Send + Sync>;

/// One confidential command may sign a full batch inside the enclave. Outlast the
/// gateway's default 900-second wait so the relay, not the client, reports a stall.
#[cfg(not(target_arch = "wasm32"))]
const CONFIDENTIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(960);

#[derive(Clone)]
pub struct HttpClient {
    client: reqwest::Client,
    config: HttpConfig,
    request_headers: Option<RequestHeaders>,
}

impl HttpClient {
    pub fn new() -> Result<Self, SdkError> {
        Self::with_config(HttpConfig::default())
    }

    pub fn with_config(config: HttpConfig) -> Result<Self, SdkError> {
        let builder = reqwest::Client::builder();

        // timeout() is not available on WASM
        #[cfg(not(target_arch = "wasm32"))]
        let builder = builder.timeout(config.timeout);

        // gzip() is not available on WASM (browser handles compression)
        #[cfg(not(target_arch = "wasm32"))]
        let builder = builder.gzip(true);

        let client = builder
            .build()
            .map_err(|e| SdkError::Network(NetworkError::ConnectionFailed(e.to_string())))?;

        Ok(Self {
            client,
            config,
            request_headers: None,
        })
    }

    pub fn with_reqwest_client(client: reqwest::Client, config: HttpConfig) -> Self {
        Self {
            client,
            config,
            request_headers: None,
        }
    }

    /// Adds the provider's headers to every request this client sends.
    pub fn with_request_headers(mut self, request_headers: RequestHeaders) -> Self {
        self.request_headers = Some(request_headers);
        self
    }

    fn request(&self, method: Method, url: &str) -> reqwest::RequestBuilder {
        let mut request = self.client.request(method, url);
        if let Some(request_headers) = &self.request_headers {
            for (name, value) in request_headers() {
                request = request.header(name, value);
            }
        }
        request
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<T, SdkError> {
        let mut request = self
            .request(Method::GET, url)
            .header("Accept", "application/json");

        // Add custom headers
        for (key, value) in headers {
            request = request.header(*key, *value);
        }

        request = request.header("Accept-Encoding", "gzip");

        let response = request.send().await?;
        self.handle_response(response).await
    }

    pub async fn post<Req: Serialize, Res: DeserializeOwned>(
        &self,
        url: &str,
        body: &Req,
        headers: &[(&str, &str)],
    ) -> Result<Res, SdkError> {
        let json_body = serde_json::to_vec(body)?;

        let mut request = self
            .request(Method::POST, url)
            .header("Accept", "application/json");

        // Add custom headers
        for (key, value) in headers {
            request = request.header(*key, *value);
        }

        request = request.header("Accept-Encoding", "gzip");

        if json_body.len() >= self.config.compression_threshold {
            let compressed = Self::gzip_compress(&json_body)?;
            request = request
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "gzip")
                .body(compressed);
        } else {
            request = request
                .header("Content-Type", "application/json")
                .body(json_body);
        }

        let response = request.send().await?;
        self.handle_response(response).await
    }

    /// Bounded, uncompressed confidential transport. Never include response
    /// bodies in public transport errors; native error details are encrypted.
    pub(crate) async fn post_bounded<Req: Serialize, Res: DeserializeOwned>(
        &self,
        url: &str,
        body: &Req,
        max_bytes: usize,
    ) -> Result<Res, SdkError> {
        let bytes = serde_json::to_vec(body)?;
        if bytes.len() > max_bytes {
            return Err(SdkError::InvalidInput(
                "Confidential request exceeds transport limit".into(),
            ));
        }
        let request = self
            .request(Method::POST, url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .body(bytes);
        #[cfg(not(target_arch = "wasm32"))]
        let request = request.timeout(self.config.timeout.max(CONFIDENTIAL_TIMEOUT));
        let response = request.send().await?;
        if !response.status().is_success() {
            return Err(SdkError::Internal(
                "Confidential relay rejected request".into(),
            ));
        }
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            return Err(SdkError::InvalidInput(
                "Confidential response exceeds transport limit".into(),
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        let bytes = {
            let mut response = response;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
                    return Err(SdkError::InvalidInput(
                        "Confidential response exceeds transport limit".into(),
                    ));
                }
                bytes.extend_from_slice(&chunk);
            }
            bytes
        };
        #[cfg(target_arch = "wasm32")]
        let bytes = {
            // Browser fetch owns the response buffering; reject before decoding.
            let bytes = response.bytes().await?;
            if bytes.len() > max_bytes {
                return Err(SdkError::InvalidInput(
                    "Confidential response exceeds transport limit".into(),
                ));
            }
            bytes
        };
        serde_json::from_slice(&bytes)
            .map_err(|_| SdkError::InvalidInput("Invalid confidential response".into()))
    }

    pub async fn post_empty<Res: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Res, SdkError> {
        let mut request = self
            .request(Method::POST, url)
            .header("Accept", "application/json");

        // Add custom headers
        for (key, value) in headers {
            request = request.header(*key, *value);
        }

        request = request.header("Accept-Encoding", "gzip");

        let response = request.send().await?;
        self.handle_response(response).await
    }

    pub async fn post_json_no_response<Req: Serialize>(
        &self,
        url: &str,
        body: &Req,
        headers: &[(&str, &str)],
    ) -> Result<(), SdkError> {
        let mut request = self.request(Method::POST, url).json(body);
        for (key, value) in headers {
            request = request.header(*key, *value);
        }
        let response = request.send().await?;
        self.handle_empty_response(response).await
    }

    pub async fn post_no_response(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<(), SdkError> {
        let mut request = self.request(Method::POST, url);

        // Add custom headers
        for (key, value) in headers {
            request = request.header(*key, *value);
        }

        let response = request.send().await?;
        self.handle_empty_response(response).await
    }

    async fn handle_empty_response(&self, response: reqwest::Response) -> Result<(), SdkError> {
        let status = response.status();

        if status.is_success() {
            Ok(())
        } else {
            let status_code = status.as_u16();
            if status_code == 429 {
                return Err(SdkError::Api(ApiError::RateLimited {
                    retry_after_secs: Self::retry_after_secs(response.headers()),
                }));
            }
            let body = response.text().await.unwrap_or_default();

            if let Ok(error_response) = serde_json::from_str::<ErrorResponse>(&body) {
                return Err(SdkError::Api(ApiError::ServerError {
                    error_code: error_response.error_code,
                    message: error_response.message,
                }));
            }

            Err(SdkError::Api(ApiError::HttpError {
                status: status_code,
                message: if body.is_empty() {
                    status.canonical_reason().unwrap_or("Unknown").to_string()
                } else {
                    body
                },
            }))
        }
    }

    pub async fn delete<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<T, SdkError> {
        let mut request = self
            .request(Method::DELETE, url)
            .header("Accept", "application/json");

        // Add custom headers
        for (key, value) in headers {
            request = request.header(*key, *value);
        }

        request = request.header("Accept-Encoding", "gzip");

        let response = request.send().await?;
        self.handle_response(response).await
    }

    async fn handle_response<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
    ) -> Result<T, SdkError> {
        let status = response.status();

        if status.is_success() {
            let body = response.bytes().await?;
            let result: T = serde_json::from_slice(&body)?;
            Ok(result)
        } else {
            let status_code = status.as_u16();
            if status_code == 429 {
                return Err(SdkError::Api(ApiError::RateLimited {
                    retry_after_secs: Self::retry_after_secs(response.headers()),
                }));
            }
            let body = response.text().await.unwrap_or_default();

            if let Ok(error_response) = serde_json::from_str::<ErrorResponse>(&body) {
                return Err(SdkError::Api(ApiError::ServerError {
                    error_code: error_response.error_code,
                    message: error_response.message,
                }));
            }

            Err(SdkError::Api(ApiError::HttpError {
                status: status_code,
                message: if body.is_empty() {
                    status.canonical_reason().unwrap_or("Unknown").to_string()
                } else {
                    body
                },
            }))
        }
    }

    fn retry_after_secs(headers: &reqwest::header::HeaderMap) -> u64 {
        headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok())
            .unwrap_or(60)
    }

    fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, SdkError> {
        use std::io::Write;

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(data)
            .map_err(|e| SdkError::Network(NetworkError::Compression(e.to_string())))?;
        encoder
            .finish()
            .map_err(|e| SdkError::Network(NetworkError::Compression(e.to_string())))
    }
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new().expect("Failed to create default HTTP client")
    }
}

impl std::fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpClient")
            .field("config", &self.config)
            .field("request_headers", &self.request_headers.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rate_limit_responses_preserve_gateway_retry_delay_for_both_response_paths() {
        let mut server = mockito::Server::new_async().await;
        let limited = server
            .mock("GET", "/limited")
            .with_status(429)
            .with_header("retry-after", "2")
            .expect(2)
            .create_async()
            .await;
        let client = HttpClient::default();
        for empty in [false, true] {
            let response = reqwest::get(format!("{}/limited", server.url()))
                .await
                .unwrap();
            let error = if empty {
                client.handle_empty_response(response).await.unwrap_err()
            } else {
                client
                    .handle_response::<serde_json::Value>(response)
                    .await
                    .unwrap_err()
            };
            assert!(matches!(
                error,
                SdkError::Api(ApiError::RateLimited {
                    retry_after_secs: 2
                })
            ));
        }
        limited.assert_async().await;
    }

    #[tokio::test]
    async fn request_header_provider_is_read_for_every_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut server = mockito::Server::new_async().await;
        let first = server
            .mock("GET", "/first")
            .match_header("x-parent-request-id", "parent-1")
            .with_body("{}")
            .create_async()
            .await;
        let second = server
            .mock("POST", "/second")
            .match_header("x-parent-request-id", "parent-2")
            .match_header("x-user-signature", "signature")
            .with_body("{}")
            .create_async()
            .await;
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let client = HttpClient::default().with_request_headers(Arc::new(move || {
            let call = counter.fetch_add(1, Ordering::SeqCst) + 1;
            vec![(
                HeaderName::from_static("x-parent-request-id"),
                HeaderValue::from_str(&format!("parent-{call}")).unwrap(),
            )]
        }));
        client
            .get::<serde_json::Value>(&format!("{}/first", server.url()), &[])
            .await
            .unwrap();
        client
            .post::<_, serde_json::Value>(
                &format!("{}/second", server.url()),
                &serde_json::json!({}),
                &[("X-User-Signature", "signature")],
            )
            .await
            .unwrap();
        first.assert_async().await;
        second.assert_async().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn timeout_maps_to_network_timeout_and_refused_port_maps_to_connection_failed() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::time::Duration;

        // 1. Slow peer that accepts and stalls longer than client timeout -> NetworkError::Timeout.
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_thread = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = slow_listener.accept() {
                let mut buf = [0u8; 256];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                let _ = stream.read(&mut buf);
                std::thread::sleep(Duration::from_millis(400));
            }
        });
        let fast_client = HttpClient::with_config(HttpConfig {
            timeout: Duration::from_millis(80),
            ..HttpConfig::default()
        })
        .unwrap();
        let err = fast_client
            .get::<serde_json::Value>(&format!("http://{slow_addr}/stall"), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::Network(NetworkError::Timeout(_))),
            "expected NetworkError::Timeout, got {err:?}"
        );
        let _ = slow_thread.join();

        // 2. Closed/refused port -> NetworkError::ConnectionFailed.
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let err = fast_client
            .get::<serde_json::Value>(&format!("http://{closed_addr}/refused"), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::Network(NetworkError::ConnectionFailed(_))),
            "expected NetworkError::ConnectionFailed, got {err:?}"
        );
    }

    #[tokio::test]
    async fn http_error_decoding_handles_corrupt_json_html_502_structured_errors_and_429_fallback()
    {
        let mut server = mockito::Server::new_async().await;
        let client = HttpClient::default();

        // 1. Corrupt/truncated JSON on 200 -> ApiError::InvalidResponse.
        let corrupt = server
            .mock("GET", "/corrupt")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"status":"ok""#)
            .create_async()
            .await;
        let err = client
            .get::<serde_json::Value>(&format!("{}/corrupt", server.url()), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::Api(ApiError::InvalidResponse(_))),
            "expected InvalidResponse, got {err:?}"
        );
        corrupt.assert_async().await;

        // 2. Non-JSON 502 HTML -> ApiError::HttpError { status: 502, .. }.
        let bad_gw = server
            .mock("GET", "/bad-gateway")
            .with_status(502)
            .with_header("content-type", "text/html")
            .with_body("<html><body>502 Bad Gateway</body></html>")
            .create_async()
            .await;
        let err = client
            .get::<serde_json::Value>(&format!("{}/bad-gateway", server.url()), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SdkError::Api(ApiError::HttpError { status: 502, ref message })
                    if message.contains("502 Bad Gateway")
            ),
            "expected HttpError 502, got {err:?}"
        );
        bad_gw.assert_async().await;

        // 3. Structured ErrorResponse -> ApiError::ServerError { error_code, message }.
        let structured = server
            .mock("GET", "/structured")
            .with_status(400)
            .with_header("content-type", "application/json")
            .with_body(
                serde_json::to_string(&ErrorResponse {
                    error_code: "INVALID_SESSION".into(),
                    message: "session expired".into(),
                    details: None,
                    retryable: false,
                })
                .unwrap(),
            )
            .create_async()
            .await;
        let err = client
            .get::<serde_json::Value>(&format!("{}/structured", server.url()), &[])
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SdkError::Api(ApiError::ServerError { ref error_code, ref message })
                    if error_code == "INVALID_SESSION" && message == "session expired"
            ),
            "expected ServerError, got {err:?}"
        );
        structured.assert_async().await;

        // 4. 429 with missing Retry-After defaults to 60s.
        let missing_retry = server
            .mock("GET", "/rate-missing")
            .with_status(429)
            .create_async()
            .await;
        let err = client
            .get::<serde_json::Value>(&format!("{}/rate-missing", server.url()), &[])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SdkError::Api(ApiError::RateLimited {
                retry_after_secs: 60
            })
        ));
        missing_retry.assert_async().await;

        // 5. 429 with garbage Retry-After defaults to 60s.
        let garbage_retry = server
            .mock("POST", "/rate-garbage")
            .with_status(429)
            .with_header("retry-after", "not-a-number")
            .create_async()
            .await;
        let err = client
            .post_no_response(&format!("{}/rate-garbage", server.url()), &[])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SdkError::Api(ApiError::RateLimited {
                retry_after_secs: 60
            })
        ));
        garbage_retry.assert_async().await;
    }

    #[tokio::test]
    async fn post_bounded_enforces_content_length_chunked_streaming_and_opaque_errors() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let mut server = mockito::Server::new_async().await;
        let client = HttpClient::default();

        // 1. Request body > max_bytes rejected client-side before sending.
        let huge_req = serde_json::json!({"payload": "x".repeat(256)});
        let err = client
            .post_bounded::<_, serde_json::Value>(
                &format!("{}/never-sent", server.url()),
                &huge_req,
                64,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidInput(ref msg) if msg.contains("exceeds transport limit")),
            "expected request limit error, got {err:?}"
        );

        // 2. Response with Content-Length > max_bytes rejected.
        let oversized = server
            .mock("POST", "/oversized")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(format!(r#"{{"data":"{}"}}"#, "a".repeat(200)))
            .create_async()
            .await;
        let err = client
            .post_bounded::<_, serde_json::Value>(
                &format!("{}/oversized", server.url()),
                &serde_json::json!({}),
                64,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidInput(ref msg) if msg.contains("exceeds transport limit")),
            "expected Content-Length limit error, got {err:?}"
        );
        oversized.assert_async().await;

        // 3. Non-2xx returns opaque Internal error without leaking response body.
        let rejected = server
            .mock("POST", "/rejected")
            .with_status(500)
            .with_body("secret-internal-stack-trace")
            .create_async()
            .await;
        let err = client
            .post_bounded::<_, serde_json::Value>(
                &format!("{}/rejected", server.url()),
                &serde_json::json!({}),
                256,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::Internal(ref msg) if msg.contains("Confidential relay rejected request") && !msg.contains("secret-internal-stack-trace")),
            "expected opaque relay rejection, got {err:?}"
        );
        rejected.assert_async().await;

        // 4. Chunked streaming response without Content-Length exceeding max_bytes is rejected.
        let chunked_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let chunked_addr = chunked_listener.local_addr().unwrap();
        let chunked_thread = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = chunked_listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let chunk1 = r#"{"a":""#.to_string() + &"b".repeat(40);
                let chunk2 = "c".repeat(40) + r#""}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    chunk1.len(),
                    chunk1,
                    chunk2.len(),
                    chunk2,
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        let err = client
            .post_bounded::<_, serde_json::Value>(
                &format!("http://{chunked_addr}/chunked"),
                &serde_json::json!({}),
                64,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidInput(ref msg) if msg.contains("exceeds transport limit")),
            "expected chunked streaming limit error, got {err:?}"
        );
        let _ = chunked_thread.join();
    }

    #[tokio::test]
    async fn with_reqwest_client_uses_supplied_client() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/custom")
            .match_header("x-custom-client", "supplied")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"ok":true}"#)
            .create_async()
            .await;

        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            HeaderName::from_static("x-custom-client"),
            HeaderValue::from_static("supplied"),
        );
        let reqwest_client = reqwest::Client::builder()
            .default_headers(default_headers)
            .build()
            .unwrap();
        let client = HttpClient::with_reqwest_client(reqwest_client, HttpConfig::default());

        let resp: serde_json::Value = client
            .get(&format!("{}/custom", server.url()), &[])
            .await
            .unwrap();
        assert_eq!(resp["ok"], true);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn post_bounded_allows_exact_max_bytes_request_and_response() {
        let mut server = mockito::Server::new_async().await;
        let payload = serde_json::json!({"ok": true});
        let exact_bytes = serde_json::to_vec(&payload).unwrap();
        let exact_len = exact_bytes.len();

        let mock = server
            .mock("POST", "/exact")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(exact_bytes)
            .create_async()
            .await;

        let client = HttpClient::default();
        let resp: serde_json::Value = client
            .post_bounded(&format!("{}/exact", server.url()), &payload, exact_len)
            .await
            .unwrap();
        assert_eq!(resp, payload);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn post_json_no_response_sends_body_and_propagates_errors() {
        let mut server = mockito::Server::new_async().await;
        let ok_mock = server
            .mock("POST", "/notify")
            .match_header("x-test-auth", "tok")
            .match_body(mockito::Matcher::Json(serde_json::json!({"event": "go"})))
            .with_status(204)
            .create_async()
            .await;
        let err_mock = server
            .mock("POST", "/notify-fail")
            .with_status(500)
            .with_body("boom")
            .create_async()
            .await;

        let client = HttpClient::default();
        client
            .post_json_no_response(
                &format!("{}/notify", server.url()),
                &serde_json::json!({"event": "go"}),
                &[("x-test-auth", "tok")],
            )
            .await
            .unwrap();
        ok_mock.assert_async().await;

        let err = client
            .post_json_no_response(
                &format!("{}/notify-fail", server.url()),
                &serde_json::json!({"event": "fail"}),
                &[],
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SdkError::Api(ApiError::HttpError { status: 500, .. })
        ));
        err_mock.assert_async().await;
    }

    #[test]
    fn gzip_compress_roundtrips_with_gz_decoder() {
        use std::io::Read;

        let input = b"keymeld compressed payload test data";
        let compressed = HttpClient::gzip_compress(input).unwrap();
        let mut decoder = flate2::read::GzDecoder::new(compressed.as_slice());
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed).unwrap();
        assert_eq!(decompressed, input);
    }
}
