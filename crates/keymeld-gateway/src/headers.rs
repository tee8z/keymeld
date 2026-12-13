use axum_extra::headers::{Header, HeaderName, HeaderValue};
use std::fmt;

/// For session-based authentication using seed-derived key pairs
/// Custom header for session signature authentication
/// Format: "v1:timestamp:nonce:signature"
/// ECDSA commits to the versioned session scope, timestamp, and nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSignature(pub String);

impl SessionSignature {
    pub fn value(&self) -> &str {
        &self.0
    }
}

impl Header for SessionSignature {
    fn name() -> &'static HeaderName {
        &SESSION_SIGNATURE_HEADER
    }

    fn decode<'i, I>(values: &mut I) -> Result<Self, axum_extra::headers::Error>
    where
        Self: Sized,
        I: Iterator<Item = &'i HeaderValue>,
    {
        let value = values
            .next()
            .ok_or_else(axum_extra::headers::Error::invalid)?;
        let signature_str = value
            .to_str()
            .map_err(|_| axum_extra::headers::Error::invalid())?;

        Ok(SessionSignature(signature_str.to_string()))
    }

    fn encode<E: Extend<HeaderValue>>(&self, values: &mut E) {
        if let Ok(value) = HeaderValue::from_str(&self.0) {
            values.extend(std::iter::once(value));
        }
    }
}

impl fmt::Display for SessionSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// For user-based authentication using user private keys (signing operations)
/// Custom header for user signature authentication (signing operations)
/// Format: "v1:timestamp:nonce:signature"
/// ECDSA commits to the versioned operation scope, user ID, timestamp, and nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSignature(pub String);

impl UserSignature {
    pub fn value(&self) -> &str {
        &self.0
    }
}

impl Header for UserSignature {
    fn name() -> &'static HeaderName {
        &USER_SIGNATURE_HEADER
    }

    fn decode<'i, I>(values: &mut I) -> Result<Self, axum_extra::headers::Error>
    where
        Self: Sized,
        I: Iterator<Item = &'i HeaderValue>,
    {
        let value = values
            .next()
            .ok_or_else(axum_extra::headers::Error::invalid)?;
        let s = value
            .to_str()
            .map_err(|_| axum_extra::headers::Error::invalid())?;
        Ok(UserSignature(s.to_string()))
    }

    fn encode<E: Extend<HeaderValue>>(&self, values: &mut E) {
        if let Ok(value) = HeaderValue::from_str(&self.0) {
            values.extend(std::iter::once(value));
        }
    }
}

impl fmt::Display for UserSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

static SESSION_SIGNATURE_HEADER: HeaderName = HeaderName::from_static("x-session-signature");
static USER_SIGNATURE_HEADER: HeaderName = HeaderName::from_static("x-user-signature");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_and_user_signature_headers_encode_and_decode() {
        let session = SessionSignature("v1:1700000000:abcd:sig1".to_string());
        let mut encoded_session = Vec::new();
        session.encode(&mut encoded_session);
        assert_eq!(encoded_session.len(), 1);
        assert_eq!(encoded_session[0], "v1:1700000000:abcd:sig1");
        let decoded_session = SessionSignature::decode(&mut encoded_session.iter()).unwrap();
        assert_eq!(decoded_session, session);

        let user = UserSignature("v1:1700000000:ef01:sig2".to_string());
        let mut encoded_user = Vec::new();
        user.encode(&mut encoded_user);
        assert_eq!(encoded_user.len(), 1);
        assert_eq!(encoded_user[0], "v1:1700000000:ef01:sig2");
        let decoded_user = UserSignature::decode(&mut encoded_user.iter()).unwrap();
        assert_eq!(decoded_user, user);
    }
}
