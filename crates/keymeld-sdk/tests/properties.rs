//! Property-based tests for `keymeld-sdk` session/user credentials and
//! end-to-end confidential command/response transport.

use keymeld_core::{
    confidential::{ConfidentialRequest, ConfidentialResponse},
    protocol::{Command, EnclaveCommand, EnclaveOutcome, Outcome, SystemCommand, SystemOutcome},
    EnclaveId,
};
use keymeld_sdk::{
    confidential::{self, PinnedEnclave},
    AuthorizationCredentials, SecureCrypto, SessionCredentials, UserCredentials,
};
use proptest::prelude::*;
use secp256k1::{SecretKey, SECP256K1};
use uuid::Uuid;

fn secret_key_strategy() -> impl Strategy<Value = SecretKey> {
    any::<[u8; 32]>().prop_filter_map("valid secp256k1 secret key", |bytes| {
        SecretKey::from_byte_array(bytes).ok()
    })
}

proptest! {
    #[test]
    fn session_credentials_encrypt_decrypt_round_trip_and_tamper_rejection(
        seed in any::<[u8; 32]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
        context in "[a-zA-Z0-9_-]{1,32}",
        flip_pos in 0usize..1024usize,
    ) {
        let creds = SessionCredentials::from_session_secret(&seed).unwrap();
        let restored = SessionCredentials::from_session_secret(&creds.export_session_secret()).unwrap();
        prop_assert_eq!(creds.public_key_bytes(), restored.public_key_bytes());
        prop_assert_eq!(creds.session_secret_hex(), restored.session_secret_hex());

        let encrypted_hex = creds.encrypt(&plaintext, &context).unwrap();
        prop_assert_eq!(creds.decrypt(&encrypted_hex, &context).unwrap(), plaintext.clone());
        prop_assert_eq!(restored.decrypt(&encrypted_hex, &context).unwrap(), plaintext);

        // Wrong AAD context is rejected.
        let wrong_ctx = format!("{context}-other");
        prop_assert!(creds.decrypt(&encrypted_hex, &wrong_ctx).is_err());

        // Wrong session secret is rejected.
        let mut other_seed = seed;
        other_seed[0] ^= 1;
        let other_creds = SessionCredentials::from_session_secret(&other_seed).unwrap();
        prop_assert!(other_creds.decrypt(&encrypted_hex, &context).is_err());

        // 1-byte tamper in decoded wire payload fails decrypt.
        let mut raw = hex::decode(&encrypted_hex).unwrap();
        let idx = flip_pos % raw.len();
        raw[idx] ^= 1;
        let tampered_hex = hex::encode(raw);
        prop_assert!(creds.decrypt(&tampered_hex, &context).is_err());
    }

    #[test]
    fn user_credentials_ecies_and_session_auth_key_derivation_invariants(
        user_sk in secret_key_strategy(),
        other_sk in secret_key_strategy(),
        enclave_sk in secret_key_strategy(),
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        session_a in "[a-zA-Z0-9_-]{1,36}",
        session_b in "[a-zA-Z0-9_-]{1,36}",
        flip_pos in 0usize..512usize,
    ) {
        prop_assume!(user_sk.secret_bytes() != other_sk.secret_bytes());
        prop_assume!(session_a != session_b);

        let user = UserCredentials::from_private_key(&user_sk.secret_bytes()).unwrap();
        let other = UserCredentials::from_private_key(&other_sk.secret_bytes()).unwrap();

        // ECIES encrypt to user's public key -> decrypt_ecies round-trip and key/tamper isolation.
        let ct = SecureCrypto::ecies_encrypt(user.public_key(), &plaintext).unwrap();
        let dec_pt = user.decrypt_ecies(&ct).unwrap();
        prop_assert_eq!(dec_pt.as_slice(), plaintext.as_slice());
        prop_assert!(other.decrypt_ecies(&ct).is_err());

        let mut tampered = ct.clone();
        let idx = flip_pos % tampered.len();
        tampered[idx] ^= 1;
        prop_assert!(user.decrypt_ecies(&tampered).is_err());

        // encrypt_private_key_for_enclave decrypts back to exact user private key.
        let enclave_pk_hex = hex::encode(enclave_sk.public_key(SECP256K1).serialize());
        let enc_key_hex = user.encrypt_private_key_for_enclave(&enclave_pk_hex).unwrap();
        let dec_key =
            SecureCrypto::ecies_decrypt(&enclave_sk, &hex::decode(&enc_key_hex).unwrap()).unwrap();
        let user_priv = user.private_key_bytes();
        prop_assert_eq!(dec_key.as_slice(), user_priv.as_slice());

        // derive_session_auth_pubkey is deterministic, distinct across sessions and distinct across users.
        let auth_a1 = user.derive_session_auth_pubkey(&session_a).unwrap();
        let auth_a2 = user.derive_session_auth_pubkey(&session_a).unwrap();
        let auth_b = user.derive_session_auth_pubkey(&session_b).unwrap();
        let other_auth_a = other.derive_session_auth_pubkey(&session_a).unwrap();

        prop_assert_eq!(auth_a1.len(), 33);
        prop_assert_eq!(&auth_a1, &auth_a2);
        prop_assert_ne!(&auth_a1, &auth_b);
        prop_assert_ne!(&auth_a1, &other_auth_a);
    }

    #[test]
    fn confidential_prepare_decrypt_encrypt_response_round_trip_and_isolation(
        enclave_sk in secret_key_strategy(),
        wrong_enclave_sk in secret_key_strategy(),
        authority_sk in secret_key_strategy(),
        response_sk in secret_key_strategy(),
        wrong_response_sk in secret_key_strategy(),
        enclave_id in 1u32..=100u32,
        key_epoch in 1u64..=100u64,
    ) {
        prop_assume!(enclave_sk.secret_bytes() != wrong_enclave_sk.secret_bytes());
        prop_assume!(response_sk.secret_bytes() != wrong_response_sk.secret_bytes());

        let enclave_pk = enclave_sk.public_key(SECP256K1).serialize().to_vec();
        let recipient =
            PinnedEnclave::dangerous_unattested(EnclaveId::new(enclave_id), enclave_pk, key_epoch)
                .unwrap();
        let authority = AuthorizationCredentials::from_secret(&authority_sk.secret_bytes()).unwrap();
        let response_key =
            AuthorizationCredentials::from_secret(&response_sk.secret_bytes()).unwrap();
        let wrong_response_key =
            AuthorizationCredentials::from_secret(&wrong_response_sk.secret_bytes()).unwrap();

        let route_id = Uuid::now_v7();
        let cmd = Command::new(EnclaveCommand::System(SystemCommand::Ping));
        let expected_cmd_id = cmd.command_id;

        let prepared =
            confidential::prepare(&recipient, route_id, cmd, &authority, &response_key).unwrap();
        prop_assert!(prepared.envelope().validate_bounds().is_ok());

        // Enclave decrypts and verifies request.
        let decrypted_req =
            ConfidentialRequest::decrypt(prepared.envelope(), &enclave_sk, key_epoch).unwrap();
        prop_assert_eq!(decrypted_req.command.command_id, expected_cmd_id);

        // Wrong enclave key or wrong epoch fails request decryption.
        prop_assert!(
            ConfidentialRequest::decrypt(prepared.envelope(), &wrong_enclave_sk, key_epoch)
                .is_err()
        );
        prop_assert!(ConfidentialRequest::decrypt(
            prepared.envelope(),
            &enclave_sk,
            key_epoch.wrapping_add(1),
        )
        .is_err());

        // Enclave encrypts response; SDK verifies and decrypts it.
        let outcome = Outcome::new(
            decrypted_req.command.clone(),
            EnclaveOutcome::System(SystemOutcome::Pong),
        );
        let resp_envelope =
            ConfidentialResponse::encrypt(&decrypted_req, outcome, &enclave_sk.secret_bytes())
                .unwrap();
        prop_assert!(resp_envelope.validate_bounds().is_ok());

        let decrypted_outcome = prepared
            .decrypt_response(&recipient, &resp_envelope, &response_key)
            .unwrap();
        prop_assert_eq!(decrypted_outcome.command_id, expected_cmd_id);
        prop_assert!(matches!(
            decrypted_outcome.response,
            EnclaveOutcome::System(SystemOutcome::Pong)
        ));

        // Wrong response key or response signed by wrong enclave key is rejected.
        prop_assert!(prepared
            .decrypt_response(&recipient, &resp_envelope, &wrong_response_key)
            .is_err());

        let forged_outcome = Outcome::new(
            decrypted_req.command.clone(),
            EnclaveOutcome::System(SystemOutcome::Pong),
        );
        let forged_resp = ConfidentialResponse::encrypt(
            &decrypted_req,
            forged_outcome,
            &wrong_enclave_sk.secret_bytes(),
        )
        .unwrap();
        prop_assert!(prepared
            .decrypt_response(&recipient, &forged_resp, &response_key)
            .is_err());
    }
}
