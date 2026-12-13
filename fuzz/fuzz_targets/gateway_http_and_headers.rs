#![no_main]

use axum_extra::headers::{Header, HeaderValue};
use keymeld_core::{
    confidential::EnclaveEnvelope,
    identifiers::{KeyId, SessionId, UserId},
};
use keymeld_gateway::{
    config::{GatewayLimits, RateLimitConfig},
    headers::{SessionSignature, UserSignature},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(header_value) = HeaderValue::from_bytes(data) {
        let mut iter = std::iter::once(&header_value);
        let _ = SessionSignature::decode(&mut iter);
        let mut iter = std::iter::once(&header_value);
        let _ = UserSignature::decode(&mut iter);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = SessionId::parse(text);
        let _ = UserId::parse(text);
        let _ = KeyId::parse(text);
    }

    if let Ok(envelope) = serde_json::from_slice::<EnclaveEnvelope>(data) {
        let _ = envelope.validate_bounds();
    }

    if let Ok(rate_limit) = serde_json::from_slice::<RateLimitConfig>(data) {
        let _ = rate_limit.validate();
    }

    if let Ok(limits) = serde_json::from_slice::<GatewayLimits>(data) {
        let _ = limits.validate();
    }
});
