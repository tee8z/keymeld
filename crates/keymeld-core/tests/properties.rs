//! Property-based tests for `keymeld-core` symmetric/ECIES cryptography
//! and HTTP request authentication invariants.

use keymeld_core::crypto::{EncryptedData, SecureCrypto, SessionSecret};
use keymeld_core::request_auth::{
    validate_timestamp, AuthKind, RequestAuth, MAX_AUTH_AGE_SECS, MAX_AUTH_FUTURE_SKEW_SECS,
};
use proptest::prelude::*;
use secp256k1::{SecretKey, SECP256K1};

fn secret_key_strategy() -> impl Strategy<Value = SecretKey> {
    any::<[u8; 32]>().prop_filter_map("valid secp256k1 secret key", |bytes| {
        SecretKey::from_byte_array(bytes).ok()
    })
}

proptest! {
    #[test]
    fn session_secret_encrypt_decrypt_round_trip_and_tamper_rejection(
        key_bytes in any::<[u8; 32]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
        context in "[a-zA-Z0-9_-]{1,32}",
        flip_pos in 0usize..1024usize,
        flip_bit in 0u8..8u8,
    ) {
        let secret = SessionSecret::from_bytes(key_bytes);

        // Hex round-trip of SessionSecret.
        let reparsed = SessionSecret::from_hex(&secret.to_hex()).unwrap();

        let encrypted = secret.encrypt(&plaintext, &context).unwrap();
        prop_assert_eq!(&secret.decrypt(&encrypted, &context).unwrap(), &plaintext);
        prop_assert_eq!(&reparsed.decrypt(&encrypted, &context).unwrap(), &plaintext);

        // Wire byte and hex round-trips of EncryptedData.
        let wire_bytes = encrypted.to_bytes().unwrap();
        let from_bytes = EncryptedData::from_bytes(&wire_bytes).unwrap();
        prop_assert_eq!(&secret.decrypt(&from_bytes, &context).unwrap(), &plaintext);

        let wire_hex = encrypted.to_hex().unwrap();
        let from_hex = EncryptedData::from_hex(&wire_hex).unwrap();
        prop_assert_eq!(&secret.decrypt(&from_hex, &context).unwrap(), &plaintext);

        // Wrong context AAD must be rejected.
        let other_context = format!("{context}-other");
        prop_assert!(secret.decrypt(&encrypted, &other_context).is_err());

        // Wrong key must be rejected.
        let mut other_key = key_bytes;
        other_key[0] ^= 1;
        let other_secret = SessionSecret::from_bytes(other_key);
        prop_assert!(other_secret.decrypt(&encrypted, &context).is_err());

        // 1-bit tamper in serialized EncryptedData fails either decode or AEAD decrypt.
        let mut tampered_bytes = wire_bytes.clone();
        let idx = flip_pos % tampered_bytes.len();
        tampered_bytes[idx] ^= 1u8 << flip_bit;
        if let Ok(tampered) = EncryptedData::from_bytes(&tampered_bytes) {
            prop_assert!(secret.decrypt(&tampered, &context).is_err());
        }
    }

    #[test]
    fn ecies_encrypt_decrypt_round_trip_and_key_isolation(
        recipient in secret_key_strategy(),
        other in secret_key_strategy(),
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        flip_pos in 0usize..512usize,
    ) {
        prop_assume!(recipient.secret_bytes() != other.secret_bytes());
        let recipient_pk = recipient.public_key(SECP256K1);

        let ciphertext = SecureCrypto::ecies_encrypt(&recipient_pk, &plaintext).unwrap();
        let decrypted = SecureCrypto::ecies_decrypt(&recipient, &ciphertext).unwrap();
        prop_assert_eq!(decrypted, plaintext);

        // Wrong recipient key fails decryption.
        prop_assert!(SecureCrypto::ecies_decrypt(&other, &ciphertext).is_err());

        // 1-bit tamper anywhere in ciphertext fails decryption.
        let mut tampered = ciphertext.clone();
        let idx = flip_pos % tampered.len();
        tampered[idx] ^= 1;
        prop_assert!(SecureCrypto::ecies_decrypt(&recipient, &tampered).is_err());
    }

    #[test]
    fn request_auth_round_trip_binding_and_timestamp_window(
        sk in secret_key_strategy(),
        other_sk in secret_key_strategy(),
        is_user in any::<bool>(),
        scope in "[a-zA-Z0-9:/_-]{1,40}",
        user_id in "[a-zA-Z0-9_-]{1,36}",
        now in 1_000_000u64..=2_000_000_000u64,
        skew in -(MAX_AUTH_AGE_SECS as i64)..=(MAX_AUTH_FUTURE_SKEW_SECS as i64),
        nonce in any::<[u8; 16]>(),
    ) {
        prop_assume!(sk.secret_bytes() != other_sk.secret_bytes());
        let pk = sk.public_key(SECP256K1);
        let other_pk = other_sk.public_key(SECP256K1);
        let kind = if is_user { AuthKind::User } else { AuthKind::Session };
        let other_kind = if is_user { AuthKind::Session } else { AuthKind::User };
        let timestamp = now.saturating_add_signed(skew);

        let auth = RequestAuth::sign(kind, &scope, &user_id, &sk, timestamp, nonce);
        let header = auth.to_header();
        let parsed = RequestAuth::parse(&header).expect("signed header must parse");
        prop_assert_eq!(parsed.timestamp, timestamp);
        prop_assert!(parsed.verify(kind, &scope, &user_id, &pk, now).is_ok());

        // Domain/scope/user/key isolation.
        let bad_scope = format!("{scope}x");
        let bad_user = format!("{user_id}x");
        prop_assert!(parsed.verify(other_kind, &scope, &user_id, &pk, now).is_err());
        prop_assert!(parsed.verify(kind, &bad_scope, &user_id, &pk, now).is_err());
        prop_assert!(parsed.verify(kind, &scope, &bad_user, &pk, now).is_err());
        prop_assert!(parsed.verify(kind, &scope, &user_id, &other_pk, now).is_err());

        // Expired or too-far-future timestamps are rejected.
        let expired_now = timestamp.saturating_add(MAX_AUTH_AGE_SECS + 1);
        prop_assert!(parsed.verify(kind, &scope, &user_id, &pk, expired_now).is_err());
        let early_now = timestamp.saturating_sub(MAX_AUTH_FUTURE_SKEW_SECS + 1);
        prop_assert!(parsed.verify(kind, &scope, &user_id, &pk, early_now).is_err());

        // Replay key is deterministic and changes when nonce or scope changes.
        let rk1 = auth.replay_key(kind, &scope, &user_id, &pk);
        let rk2 = parsed.replay_key(kind, &scope, &user_id, &pk);
        prop_assert_eq!(&rk1, &rk2);

        let mut other_nonce = nonce;
        other_nonce[0] ^= 1;
        let auth_other_nonce = RequestAuth::sign(kind, &scope, &user_id, &sk, timestamp, other_nonce);
        prop_assert_ne!(
            rk1,
            auth_other_nonce.replay_key(kind, &scope, &user_id, &pk)
        );
    }

    #[test]
    fn validate_timestamp_exact_boundaries(
        now in 10_000u64..=2_000_000_000u64,
        offset in -1000i64..=1000i64,
    ) {
        let ts = now.saturating_add_signed(offset);
        let expected_ok = now.saturating_sub(ts) <= MAX_AUTH_AGE_SECS
            && ts.saturating_sub(now) <= MAX_AUTH_FUTURE_SKEW_SECS;
        prop_assert_eq!(validate_timestamp(ts, now).is_ok(), expected_ok);
    }
}
