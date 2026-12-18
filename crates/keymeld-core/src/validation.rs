use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::{
    crypto::SecureCrypto,
    protocol::{AdaptorConfig, AdaptorHint, AdaptorSignatureResult, AdaptorType},
    EncryptedData, KeyMeldError, SessionSecret,
};

pub struct Validator;

impl Validator {
    pub fn validate_non_empty_string(value: &str, field_name: &str) -> Result<(), KeyMeldError> {
        if value.is_empty() {
            return Err(KeyMeldError::InvalidConfiguration(format!(
                "{field_name} cannot be empty"
            )));
        }
        Ok(())
    }

    pub fn validate_vec_length<T>(
        vec: &[T],
        min: Option<usize>,
        max: Option<usize>,
        field_name: &str,
    ) -> Result<(), KeyMeldError> {
        if let Some(min_len) = min {
            if vec.len() < min_len {
                return Err(KeyMeldError::InvalidConfiguration(format!(
                    "{field_name} must have at least {min_len} items"
                )));
            }
        }
        if let Some(max_len) = max {
            if vec.len() > max_len {
                return Err(KeyMeldError::InvalidConfiguration(format!(
                    "{field_name} exceeds max {max_len} items"
                )));
            }
        }
        Ok(())
    }

    pub fn validate_timeout_range(timeout: Option<u64>) -> Result<(), KeyMeldError> {
        if let Some(timeout_val) = timeout {
            if timeout_val == 0 || timeout_val > 86400 {
                return Err(KeyMeldError::InvalidConfiguration(
                    "Timeout must be between 1 and 86400 seconds".to_string(),
                ));
            }
        }
        Ok(())
    }
}

pub fn generate_session_secret() -> Result<String, KeyMeldError> {
    SecureCrypto::generate_session_secret()
}

pub fn validate_encrypted_session_secret(
    encrypted_secret: &str,
    stored_hash: &str,
) -> Result<(), KeyMeldError> {
    SecureCrypto::validate_encrypted_session_secret(Some(encrypted_secret), Some(stored_hash))
}

pub fn decrypt_signature_with_secret(
    encrypted_signature_hex: &str,
    session_secret: &str,
) -> Result<Vec<u8>, KeyMeldError> {
    let encrypted_data = EncryptedData::from_hex(encrypted_signature_hex)?;
    let secret = SessionSecret::from_hex(session_secret)?;
    secret.decrypt(&encrypted_data, "signature")
}

pub fn validate_session_signature(
    session_id: &str,
    signature_header: &str,
    session_public_key: &[u8],
) -> Result<(), KeyMeldError> {
    let proof = crate::request_auth::RequestAuth::parse(signature_header)?;
    let public_key = secp256k1::PublicKey::from_slice(session_public_key)
        .map_err(|e| KeyMeldError::ValidationError(format!("Invalid session public key: {e}")))?;
    proof.verify(
        crate::request_auth::AuthKind::Session,
        session_id,
        "",
        &public_key,
        crate::request_auth::now_timestamp_secs()?,
    )
}

pub fn decrypt_message_with_secret(
    encrypted_message_hex: &str,
    session_secret: &str,
) -> Result<String, KeyMeldError> {
    let encrypted_data = EncryptedData::from_hex(encrypted_message_hex)?;
    let secret = SessionSecret::from_hex(session_secret)?;
    let decrypted_bytes = secret.decrypt(&encrypted_data, "message")?;
    String::from_utf8(decrypted_bytes)
        .map_err(|e| KeyMeldError::CryptoError(format!("Invalid UTF-8: {e}")))
}

pub fn encrypt_session_data(data: &str, session_secret: &str) -> Result<String, KeyMeldError> {
    let secret = SessionSecret::from_hex(session_secret)?;
    let encrypted_data = secret.encrypt(data.as_bytes(), "session_data")?;
    encrypted_data.to_hex()
}

/// Encrypt session data and return as JSON (for single-signer signing)
pub fn encrypt_session_data_json(data: &str, session_secret: &str) -> Result<String, KeyMeldError> {
    let secret = SessionSecret::from_hex(session_secret)?;
    let encrypted_data = secret.encrypt(data.as_bytes(), "message")?;
    serde_json::to_string(&encrypted_data).map_err(|e| {
        KeyMeldError::SerializationError(format!("Failed to serialize EncryptedData: {}", e))
    })
}

pub fn decrypt_session_data(
    encrypted_data_hex: &str,
    session_secret: &str,
) -> Result<String, KeyMeldError> {
    if encrypted_data_hex.is_empty() {
        return Ok(String::new());
    }

    let encrypted_data = EncryptedData::from_hex(encrypted_data_hex)?;
    let secret = SessionSecret::from_hex(session_secret)?;
    let decrypted_bytes = secret.decrypt(&encrypted_data, "session_data")?;
    String::from_utf8(decrypted_bytes).map_err(|e| {
        KeyMeldError::CryptoError(format!(
            "Failed to convert decrypted session data to string: {e}"
        ))
    })
}

pub fn encrypt_structured_data_with_session_key<T: serde::Serialize>(
    data: &T,
    session_secret: &str,
    context: &str,
) -> Result<String, KeyMeldError> {
    let secret = SessionSecret::from_hex(session_secret)?;
    let encrypted_data = secret.encrypt_value(data, context)?;
    encrypted_data.to_hex()
}

pub fn decrypt_structured_data_with_session_key<T: serde::de::DeserializeOwned>(
    encrypted_data_hex: &str,
    session_secret: &str,
    context: &str,
) -> Result<T, KeyMeldError> {
    if encrypted_data_hex.is_empty() {
        return Err(KeyMeldError::CryptoError(
            "Empty encrypted data".to_string(),
        ));
    }

    let encrypted_data = EncryptedData::from_hex(encrypted_data_hex)?;
    let secret = SessionSecret::from_hex(session_secret)?;
    secret.decrypt_value(&encrypted_data, context)
}

pub fn encrypt_structured_data_with_enclave_key<T: serde::Serialize>(
    data: &T,
    enclave_public_key_hex: &str,
) -> Result<String, KeyMeldError> {
    let encrypted_bytes =
        SecureCrypto::encrypt_structured_data_with_enclave_key(data, enclave_public_key_hex)?;
    Ok(hex::encode(encrypted_bytes))
}

pub fn decrypt_structured_data_with_enclave_key<T: serde::de::DeserializeOwned>(
    encrypted_data_hex: &str,
    enclave_private_key: &secp256k1::SecretKey,
) -> Result<T, KeyMeldError> {
    if encrypted_data_hex.is_empty() {
        return Err(KeyMeldError::CryptoError(
            "Empty encrypted data".to_string(),
        ));
    }

    let encrypted_bytes = hex::decode(encrypted_data_hex)
        .map_err(|e| KeyMeldError::CryptoError(format!("Failed to decode hex: {e}")))?;

    SecureCrypto::decrypt_structured_data_with_enclave_key(&encrypted_bytes, enclave_private_key)
}

pub fn decrypt_adaptor_configs(
    encrypted_configs_hex: &str,
    session_secret: &str,
) -> Result<Vec<AdaptorConfig>, KeyMeldError> {
    if encrypted_configs_hex.is_empty() {
        return Ok(Vec::new());
    }

    let encrypted_data = EncryptedData::from_hex(encrypted_configs_hex)?;
    let secret = SessionSecret::from_hex(session_secret)?;
    let decrypted_bytes = secret.decrypt(&encrypted_data, "adaptor_configs")?;

    let configs: Vec<AdaptorConfig> = serde_json::from_slice(&decrypted_bytes).map_err(|e| {
        KeyMeldError::CryptoError(format!("Failed to deserialize adaptor configs: {e}"))
    })?;
    validate_decrypted_adaptor_configs(&configs)?;
    Ok(configs)
}

pub fn encrypt_adaptor_configs_for_client(
    configs: &[AdaptorConfig],
    session_secret: &str,
) -> Result<String, KeyMeldError> {
    validate_decrypted_adaptor_configs(configs)?;
    if configs.is_empty() {
        return Ok(String::new());
    }

    let serialized = serde_json::to_vec(configs).map_err(|e| {
        KeyMeldError::CryptoError(format!("Failed to serialize adaptor configs: {e}"))
    })?;

    let secret = SessionSecret::from_hex(session_secret)?;
    let encrypted_data = secret.encrypt(&serialized, "adaptor_configs")?;
    encrypted_data.to_hex()
}

pub fn validate_decrypted_adaptor_configs(configs: &[AdaptorConfig]) -> Result<(), KeyMeldError> {
    let mut adaptor_ids = BTreeSet::new();
    for config in configs {
        if !adaptor_ids.insert(config.adaptor_id) {
            return Err(KeyMeldError::InvalidConfiguration(
                "Adaptor IDs must be unique within each batch item".into(),
            ));
        }
        match config.adaptor_type {
            AdaptorType::Single => {
                if config.adaptor_points.len() != 1 {
                    return Err(KeyMeldError::InvalidConfiguration(
                        "Single adaptor requires exactly 1 point".to_string(),
                    ));
                }
            }
            AdaptorType::And | AdaptorType::Or => {
                return Err(KeyMeldError::InvalidConfiguration(
                    "And and Or adaptor modes are unsupported; use Single with one point".into(),
                ));
            }
        }

        for point_hex in &config.adaptor_points {
            if point_hex.len() != 66 {
                return Err(KeyMeldError::InvalidConfiguration(
                    "Adaptor point must be 66 hex characters (33 bytes compressed secp256k1)"
                        .to_string(),
                ));
            }

            let point_bytes = match hex::decode(point_hex) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return Err(KeyMeldError::InvalidConfiguration(
                        "Adaptor point must be valid hex".to_string(),
                    ))
                }
            };

            if point_bytes[0] != 0x02 && point_bytes[0] != 0x03 {
                return Err(KeyMeldError::InvalidConfiguration(
                    "Adaptor point must be a valid compressed secp256k1 point".to_string(),
                ));
            }
            secp256k1::PublicKey::from_slice(&point_bytes).map_err(|_| {
                KeyMeldError::InvalidConfiguration(
                    "Adaptor point is not a valid secp256k1 curve point".into(),
                )
            })?;
        }

        if let Some(hints) = &config.hints {
            for hint in hints {
                match hint {
                    AdaptorHint::Scalar(bytes) => {
                        if bytes.len() != 32 {
                            return Err(KeyMeldError::InvalidConfiguration(
                                "Scalar hint must be 32 bytes".to_string(),
                            ));
                        }
                    }
                    AdaptorHint::Point(bytes) => {
                        if bytes.len() != 33 {
                            return Err(KeyMeldError::InvalidConfiguration(
                                "Point hint must be 33 bytes".to_string(),
                            ));
                        }
                        if bytes[0] != 0x02 && bytes[0] != 0x03 {
                            return Err(KeyMeldError::InvalidConfiguration(
                                "Point hint must be a valid compressed secp256k1 point".to_string(),
                            ));
                        }
                    }
                    AdaptorHint::Hash(bytes) => {
                        if bytes.len() != 32 {
                            return Err(KeyMeldError::InvalidConfiguration(
                                "Hash hint must be 32 bytes".to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn decrypt_adaptor_signatures_with_secret(
    encrypted_signatures_hex: &str,
    session_secret: &str,
) -> Result<BTreeMap<Uuid, AdaptorSignatureResult>, KeyMeldError> {
    if encrypted_signatures_hex.is_empty() {
        return Ok(BTreeMap::new());
    }

    let encrypted_data = EncryptedData::from_hex(encrypted_signatures_hex)?;
    let secret = SessionSecret::from_hex(session_secret)?;
    let decrypted_bytes = secret.decrypt(&encrypted_data, "adaptor_signatures")?;

    serde_json::from_slice(&decrypted_bytes).map_err(|e| {
        KeyMeldError::CryptoError(format!("Failed to deserialize adaptor signatures: {e}"))
    })
}

#[cfg(test)]
mod adaptor_validation_tests {
    use super::*;

    fn point() -> String {
        hex::encode(
            secp256k1::SecretKey::from_byte_array([17; 32])
                .unwrap()
                .public_key(secp256k1::SECP256K1)
                .serialize(),
        )
    }

    #[test]
    fn unsupported_modes_are_rejected_even_when_ciphertext_bypasses_client_validation() {
        let secret = SessionSecret::from_bytes([18; 32]);
        for config in [
            AdaptorConfig::and(vec![point(), point()]),
            AdaptorConfig::or(vec![point(), point()])
                .with_hints(vec![AdaptorHint::Hash(vec![19; 32])]),
        ] {
            let configs = vec![config];
            assert!(validate_decrypted_adaptor_configs(&configs).is_err());
            let encrypted = secret
                .encrypt(&serde_json::to_vec(&configs).unwrap(), "adaptor_configs")
                .unwrap()
                .to_hex()
                .unwrap();
            assert!(decrypt_adaptor_configs(&encrypted, &hex::encode(secret.as_bytes())).is_err());
        }
    }

    #[test]
    fn single_requires_one_valid_point_and_unique_config_ids() {
        let valid = AdaptorConfig::single(point());
        validate_decrypted_adaptor_configs(std::slice::from_ref(&valid)).unwrap();
        assert!(validate_decrypted_adaptor_configs(&[valid.clone(), valid.clone()]).is_err());
        let mut invalid = valid.clone();
        invalid.adaptor_points.clear();
        assert!(validate_decrypted_adaptor_configs(&[invalid]).is_err());
        let mut invalid = valid;
        invalid.adaptor_points.push(point());
        assert!(validate_decrypted_adaptor_configs(&[invalid]).is_err());
        let invalid_point = format!("02{}", "ff".repeat(32));
        assert!(
            validate_decrypted_adaptor_configs(&[AdaptorConfig::single(invalid_point)]).is_err()
        );

        // Point hint validation: length == 33 and prefix 0x02 or 0x03.
        let mut p02 = vec![0x02u8; 33];
        p02[1] = 0x11;
        let mut p03 = vec![0x03u8; 33];
        p03[1] = 0x11;
        let p04 = vec![0x04u8; 33];
        let short_pt = vec![0x02u8; 32];
        validate_decrypted_adaptor_configs(&[
            AdaptorConfig::single(point()).with_hints(vec![AdaptorHint::Point(p02)])
        ])
        .unwrap();
        validate_decrypted_adaptor_configs(&[
            AdaptorConfig::single(point()).with_hints(vec![AdaptorHint::Point(p03)])
        ])
        .unwrap();
        assert!(validate_decrypted_adaptor_configs(&[
            AdaptorConfig::single(point()).with_hints(vec![AdaptorHint::Point(p04)])
        ])
        .is_err());
        assert!(validate_decrypted_adaptor_configs(&[
            AdaptorConfig::single(point()).with_hints(vec![AdaptorHint::Point(short_pt)])
        ])
        .is_err());
    }

    #[test]
    fn validator_helpers_and_crypto_wrappers_work_and_enforce_bounds() {
        assert!(Validator::validate_non_empty_string("ok", "field").is_ok());
        assert!(Validator::validate_non_empty_string("", "field").is_err());

        assert!(Validator::validate_vec_length(&[1, 2], Some(2), Some(2), "v").is_ok());
        assert!(Validator::validate_vec_length(&[1, 2, 3], Some(2), None, "v").is_ok());
        assert!(Validator::validate_vec_length(&[1], Some(2), None, "v").is_err());
        assert!(Validator::validate_vec_length(&[1], None, Some(2), "v").is_ok());
        assert!(Validator::validate_vec_length(&[1, 2, 3], None, Some(2), "v").is_err());

        assert!(Validator::validate_timeout_range(None).is_ok());
        assert!(Validator::validate_timeout_range(Some(0)).is_err());
        assert!(Validator::validate_timeout_range(Some(1)).is_ok());
        assert!(Validator::validate_timeout_range(Some(86400)).is_ok());
        assert!(Validator::validate_timeout_range(Some(86401)).is_err());

        let s1 = generate_session_secret().unwrap();
        let s2 = generate_session_secret().unwrap();
        assert_eq!(s1.len(), 64);
        assert_ne!(s1, s2);
        let parsed = SessionSecret::from_hex(&s1).unwrap();

        let hash = SecureCrypto::hash_encrypted_secret("enc-secret");
        assert!(validate_encrypted_session_secret("enc-secret", &hash).is_ok());
        assert!(validate_encrypted_session_secret("wrong", &hash).is_err());

        let sig_bytes = vec![10u8, 20, 30, 40];
        let enc_sig = parsed
            .encrypt_signature(&sig_bytes)
            .unwrap()
            .to_hex()
            .unwrap();
        assert_eq!(
            decrypt_signature_with_secret(&enc_sig, &s1).unwrap(),
            sig_bytes
        );

        let sk = secp256k1::SecretKey::from_byte_array([21; 32]).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(secp256k1::SECP256K1, &sk);
        let now = crate::request_auth::now_timestamp_secs().unwrap();
        let proof = crate::request_auth::RequestAuth::sign(
            crate::request_auth::AuthKind::Session,
            "sess-abc",
            "",
            &sk,
            now,
            [9; 16],
        );
        validate_session_signature("sess-abc", &proof.to_header(), &pk.serialize()).unwrap();
        assert!(
            validate_session_signature("other-sess", &proof.to_header(), &pk.serialize()).is_err()
        );

        let enc_msg = parsed
            .encrypt_message("hello-world")
            .unwrap()
            .to_hex()
            .unwrap();
        assert_eq!(
            decrypt_message_with_secret(&enc_msg, &s1).unwrap(),
            "hello-world"
        );

        let enc_session = encrypt_session_data("session-text", &s1).unwrap();
        assert_eq!(
            decrypt_session_data(&enc_session, &s1).unwrap(),
            "session-text"
        );

        let enc_json = encrypt_session_data_json("json-msg", &s1).unwrap();
        let enc_data: EncryptedData = serde_json::from_str(&enc_json).unwrap();
        assert_eq!(parsed.decrypt_message(&enc_data).unwrap(), "json-msg");

        let structured = vec![7u32, 8, 9];
        let enc_struct =
            encrypt_structured_data_with_session_key(&structured, &s1, "custom_ctx").unwrap();
        let dec_struct: Vec<u32> =
            decrypt_structured_data_with_session_key(&enc_struct, &s1, "custom_ctx").unwrap();
        assert_eq!(dec_struct, structured);

        let (enclave_sk, enclave_pk) = SecureCrypto::generate_enclave_keypair().unwrap();
        let enc_enclave = encrypt_structured_data_with_enclave_key(
            &structured,
            &hex::encode(enclave_pk.serialize()),
        )
        .unwrap();
        let dec_enclave: Vec<u32> =
            decrypt_structured_data_with_enclave_key(&enc_enclave, &enclave_sk).unwrap();
        assert_eq!(dec_enclave, structured);

        let adaptor_id = Uuid::now_v7();
        let mut map = BTreeMap::new();
        map.insert(
            adaptor_id,
            AdaptorSignatureResult {
                adaptor_id,
                adaptor_type: AdaptorType::Single,
                signature_scalar: vec![1; 32],
                nonce_point: vec![2; 33],
                adaptor_points: vec![vec![3; 33]],
                hints: None,
                aggregate_adaptor_point: vec![4; 33],
            },
        );
        let enc_adaptor_sigs = parsed
            .encrypt(&serde_json::to_vec(&map).unwrap(), "adaptor_signatures")
            .unwrap()
            .to_hex()
            .unwrap();
        let dec_map = decrypt_adaptor_signatures_with_secret(&enc_adaptor_sigs, &s1).unwrap();
        assert_eq!(dec_map.len(), 1);
        assert_eq!(dec_map[&adaptor_id].signature_scalar, vec![1; 32]);
    }

    #[test]
    fn adaptor_hint_scalar_and_hash_reject_non_32_byte_lengths() {
        for invalid_hint in [
            AdaptorHint::Scalar(vec![0x11; 31]),
            AdaptorHint::Scalar(vec![0x11; 33]),
            AdaptorHint::Hash(vec![0x22; 31]),
            AdaptorHint::Hash(vec![0x22; 33]),
        ] {
            let cfg = AdaptorConfig::single(point()).with_hints(vec![invalid_hint]);
            assert!(validate_decrypted_adaptor_configs(&[cfg]).is_err());
        }
    }

    #[test]
    fn empty_session_and_signature_inputs_and_hint_roundtrip_preserve_values() {
        let secret = generate_session_secret().unwrap();

        assert_eq!(decrypt_session_data("", &secret).unwrap(), "");
        assert!(decrypt_adaptor_signatures_with_secret("", &secret)
            .unwrap()
            .is_empty());

        let config =
            AdaptorConfig::single(point()).with_hints(vec![AdaptorHint::Scalar(vec![0x33; 32])]);
        let encrypted =
            encrypt_adaptor_configs_for_client(std::slice::from_ref(&config), &secret).unwrap();

        let decrypted = decrypt_adaptor_configs(&encrypted, &secret).unwrap();
        assert_eq!(decrypted.len(), 1);
        assert_eq!(decrypted[0].adaptor_id, config.adaptor_id);
        assert_eq!(decrypted[0].adaptor_points, config.adaptor_points);
        assert!(matches!(
            decrypted[0].hints.as_deref(),
            Some([AdaptorHint::Scalar(bytes)]) if bytes == &[0x33; 32]
        ));
    }
}
