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

mod authorization_properties {
    use super::secret_key_strategy;
    use keymeld_core::authorization::{
        authorization_digest, sign_authorization, verify_authorization,
        EnclaveRecipientAuthorization, ParticipantApproval, ParticipantRoster,
        RegistrationAuthorization, RegistrationContext, RegistrationEnvelope,
        SessionAuthorizationManifest, SignedRoster, SignedSessionManifest, SigningAuthorization,
    };
    use keymeld_core::crypto::SecureCrypto;
    use keymeld_core::protocol::{EnclaveBatchItem, TaprootTweak};
    use keymeld_core::{EnclaveId, SessionId, UserId};
    use proptest::prelude::*;
    use secp256k1::SECP256K1;
    use std::collections::{BTreeMap, BTreeSet};
    use uuid::Uuid;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn authorization_domain_separation_prevents_cross_domain_forgery(
            sk in secret_key_strategy(),
            domain_a in "[a-zA-Z0-9_-]{1,24}",
            domain_b in "[a-zA-Z0-9_-]{1,24}",
            payload in prop::collection::vec(any::<u8>(), 0..128),
        ) {
            prop_assume!(domain_a != domain_b);
            let pk = sk.public_key(SECP256K1).serialize();
            let secret = sk.secret_bytes();

            let d_a = authorization_digest(&domain_a, &payload).unwrap();
            let d_b = authorization_digest(&domain_b, &payload).unwrap();
            prop_assert_ne!(d_a, d_b);

            let sig = sign_authorization(&secret, &domain_a, &payload).unwrap();
            prop_assert!(verify_authorization(&pk, &domain_a, &payload, &sig).is_ok());
            prop_assert!(verify_authorization(&pk, &domain_b, &payload, &sig).is_err());
        }

        #[test]
        fn manifest_recipient_registration_and_roster_round_trip_and_reject_tamper(
            creator_sk in secret_key_strategy(),
            signing_sk in secret_key_strategy(),
            session_sk in secret_key_strategy(),
            invite_a_sk in secret_key_strategy(),
            invite_b_sk in secret_key_strategy(),
            part_a_sk in secret_key_strategy(),
            part_b_sk in secret_key_strategy(),
            enclave_a_sk in secret_key_strategy(),
            enclave_b_sk in secret_key_strategy(),
            timeout_secs in 30u64..=3600u64,
            enclave_key_epoch in 1u64..=100u64,
        ) {
            let pks: BTreeSet<[u8; 33]> = [
                &creator_sk,
                &signing_sk,
                &session_sk,
                &invite_a_sk,
                &invite_b_sk,
                &part_a_sk,
                &part_b_sk,
                &enclave_a_sk,
                &enclave_b_sk,
            ]
            .into_iter()
            .map(|sk| sk.public_key(SECP256K1).serialize())
            .collect();
            prop_assume!(pks.len() == 9);

            let session_id = SessionId::new_v7();
            let user_a = UserId::new_v7();
            let user_b = UserId::new_v7();
            let enc_a = EnclaveId::new(1);
            let enc_b = EnclaveId::new(2);

            let manifest = SignedSessionManifest::sign(
                SessionAuthorizationManifest {
                    keygen_session_id: session_id.clone(),
                    coordinator_user_id: user_a.clone(),
                    creator_pubkey: creator_sk.public_key(SECP256K1).serialize().to_vec(),
                    signing_pubkey: signing_sk.public_key(SECP256K1).serialize().to_vec(),
                    session_public_key: session_sk.public_key(SECP256K1).serialize().to_vec(),
                    participant_verifiers: BTreeMap::from([
                        (user_a.clone(), invite_a_sk.public_key(SECP256K1).serialize().to_vec()),
                        (user_b.clone(), invite_b_sk.public_key(SECP256K1).serialize().to_vec()),
                    ]),
                    timeout_secs,
                    max_signing_sessions: Some(5),
                    encrypted_taproot_tweak: "00".into(),
                    subset_definitions: vec![],
                    deposit_scope: None,
                },
                &creator_sk.secret_bytes(),
            )
            .unwrap();
            prop_assert!(manifest.verify().is_ok());

            // JSON round-trip preserves signature & digest.
            let manifest_json = serde_json::to_vec(&manifest).unwrap();
            let reparsed_manifest: SignedSessionManifest =
                serde_json::from_slice(&manifest_json).unwrap();
            prop_assert!(reparsed_manifest.verify().is_ok());
            prop_assert_eq!(reparsed_manifest.digest().unwrap(), manifest.digest().unwrap());

            // Tampering manifest breaks verification.
            let mut tampered_manifest = manifest.clone();
            tampered_manifest.manifest.timeout_secs = timeout_secs.wrapping_add(1);
            prop_assert!(tampered_manifest.verify().is_err());

            // EnclaveRecipientAuthorization round-trip and tamper rejection.
            let recipients = EnclaveRecipientAuthorization::sign(
                &manifest,
                BTreeMap::from([(user_a.clone(), enc_a), (user_b.clone(), enc_b)]),
                BTreeMap::from([
                    (enc_a, enclave_a_sk.public_key(SECP256K1).serialize().to_vec()),
                    (enc_b, enclave_b_sk.public_key(SECP256K1).serialize().to_vec()),
                ]),
                &creator_sk.secret_bytes(),
            )
            .unwrap();
            prop_assert!(recipients.verify(&manifest).is_ok());
            let mut tampered_recipients = recipients.clone();
            tampered_recipients.user_enclave_assignments.insert(user_b.clone(), enc_a);
            prop_assert!(tampered_recipients.verify(&manifest).is_err());

            // RegistrationEnvelope & RegistrationAuthorization round-trip and tamper rejection.
            let manifest_hash = manifest.digest().unwrap();
            let make_reg = |user: &UserId,
                            enc: EnclaveId,
                            part_sk: &secp256k1::SecretKey,
                            invite_sk: &secp256k1::SecretKey| {
                let (_, auth_pk) = SecureCrypto::derive_session_auth_keypair(
                    &part_sk.secret_bytes(),
                    &session_id.to_string(),
                )
                .unwrap();
                let ctx = RegistrationContext {
                    keygen_session_id: session_id.clone(),
                    manifest_hash: manifest_hash.clone(),
                    user_id: user.clone(),
                    enclave_id: enc,
                    enclave_key_epoch,
                    public_key: part_sk.public_key(SECP256K1).serialize().to_vec(),
                    auth_pubkey: auth_pk.serialize().to_vec(),
                    require_signing_approval: true,
                };
                let env = RegistrationEnvelope::new(ctx.clone(), &part_sk.secret_bytes()).unwrap();
                let ct = hex::encode(serde_json::to_vec(&env).unwrap());
                let auth =
                    RegistrationAuthorization::sign(&invite_sk.secret_bytes(), ctx, &ct).unwrap();
                (env, ct, auth)
            };

            let (env_a, ct_a, reg_auth_a) = make_reg(&user_a, enc_a, &part_a_sk, &invite_a_sk);
            let (env_b, ct_b, reg_auth_b) = make_reg(&user_b, enc_b, &part_b_sk, &invite_b_sk);
            prop_assert!(env_a.verify_for(&manifest).is_ok());
            prop_assert!(env_b.verify_for(&manifest).is_ok());
            prop_assert!(reg_auth_a.verify(&manifest, &ct_a).is_ok());
            prop_assert!(reg_auth_b.verify(&manifest, &ct_b).is_ok());

            // Tampering RegistrationEnvelope deposit flag or RegistrationAuthorization ciphertext fails.
            let mut tampered_env = env_a;
            tampered_env.deposit = true;
            prop_assert!(tampered_env.verify().is_err());
            prop_assert!(reg_auth_a.verify(&manifest, "deadbeef").is_err());

            // SignedRoster round-trip, registration + aggregate verification, and tamper rejection.
            let mut sorted_pks = vec![
                part_a_sk.public_key(SECP256K1),
                part_b_sk.public_key(SECP256K1),
            ];
            sorted_pks.sort_by_key(|k| k.serialize());
            let agg_pk: keymeld_core::PublicKey =
                keymeld_core::KeyAggContext::new(sorted_pks)
                    .unwrap()
                    .aggregated_pubkey();
            let roster = ParticipantRoster {
                keygen_session_id: session_id,
                manifest_hash,
                participants: BTreeMap::from([
                    (user_a.clone(), part_a_sk.public_key(SECP256K1).serialize().to_vec()),
                    (user_b.clone(), part_b_sk.public_key(SECP256K1).serialize().to_vec()),
                ]),
                registrations: BTreeMap::from([(user_a, reg_auth_a), (user_b, reg_auth_b)]),
                aggregate_public_key: agg_pk.serialize().to_vec(),
                subset_aggregate_keys: BTreeMap::new(),
                subset_definitions: vec![],
                taproot_tweak: TaprootTweak::None,
            };
            let signed_roster = SignedRoster::sign(roster, &enclave_a_sk.secret_bytes()).unwrap();
            let enclave_a_pk = enclave_a_sk.public_key(SECP256K1).serialize();
            let enclave_b_pk = enclave_b_sk.public_key(SECP256K1).serialize();
            prop_assert!(signed_roster.verify(&enclave_a_pk).is_ok());
            prop_assert!(signed_roster.verify(&enclave_b_pk).is_err());
            prop_assert!(signed_roster.verify_registrations(&manifest).is_ok());
            prop_assert!(signed_roster.roster.verify_aggregates().is_ok());

            let mut tampered_roster = signed_roster.clone();
            tampered_roster.roster.aggregate_public_key[0] ^= 1;
            prop_assert!(tampered_roster.verify(&enclave_a_pk).is_err());
            prop_assert!(tampered_roster.roster.verify_aggregates().is_err());
        }

        #[test]
        fn signing_authorization_and_participant_approval_bind_batch_and_window(
            signing_sk in secret_key_strategy(),
            other_sk in secret_key_strategy(),
            timeout_secs in 1u64..=3600u64,
            now in 1_000_000u64..=2_000_000_000u64,
            skew in -300i64..=30i64,
            msg_hex in "[0-9a-f]{16,64}",
        ) {
            prop_assume!(signing_sk.secret_bytes() != other_sk.secret_bytes());
            let keygen_id = SessionId::new_v7();
            let signing_id = SessionId::new_v7();
            let other_signing_id = SessionId::new_v7();
            let user_id = UserId::new_v7();
            let batch = vec![EnclaveBatchItem {
                batch_item_id: Uuid::now_v7(),
                encrypted_message: msg_hex,
                encrypted_adaptor_configs: None,
                encrypted_taproot_tweak: "00".into(),
                subset_id: None,
            }];

            let signing_pk = signing_sk.public_key(SECP256K1).serialize();
            let other_pk = other_sk.public_key(SECP256K1).serialize();

            let auth = SigningAuthorization::sign(
                &signing_sk.secret_bytes(),
                &keygen_id,
                &signing_id,
                timeout_secs,
                &batch,
            )
            .unwrap();
            prop_assert!(auth.verify(&signing_pk, &keygen_id, &signing_id, &batch).is_ok());
            prop_assert!(auth.verify(&other_pk, &keygen_id, &signing_id, &batch).is_err());
            prop_assert!(auth.verify(&signing_pk, &keygen_id, &other_signing_id, &batch).is_err());
            prop_assert!(auth.verify(&signing_pk, &keygen_id, &signing_id, &[]).is_err());

            let ts = now.saturating_add_signed(skew);
            let approval = ParticipantApproval::sign(
                &signing_sk.secret_bytes(),
                user_id,
                &keygen_id,
                &signing_id,
                ts,
                &batch,
            )
            .unwrap();
            prop_assert!(approval
                .verify(&signing_pk, &keygen_id, &signing_id, &batch, now)
                .is_ok());
            prop_assert!(approval
                .verify(&other_pk, &keygen_id, &signing_id, &batch, now)
                .is_err());
            prop_assert!(approval
                .verify(&signing_pk, &keygen_id, &signing_id, &batch, ts.saturating_add(301))
                .is_err());
            prop_assert!(approval
                .verify(&signing_pk, &keygen_id, &signing_id, &batch, ts.saturating_sub(31))
                .is_err());
        }
    }
}

mod escrow_properties {
    use super::secret_key_strategy;
    use keymeld_core::escrow::{
        decode,
        protocol::{
            EscrowCommand, EscrowResponse, Operation, Payload, ReceiptContext, RequestContext,
        },
        sha256, Action, ActionAttempt, ActionGrant, ApplicationContext, Condition, ConditionProof,
        EscrowContext, EscrowPolicy, ExecutionLedger, ExecutionStatus, Permission,
        PreparationPolicy, PublicKeyBytes, Recipient, Repetition, SecretCommitment,
        SignedEscrowPolicy, MAX_SECRET_BYTES, SCHEMA_VERSION,
    };
    use keymeld_core::{EnclaveId, SessionId, UserId};
    use proptest::prelude::*;
    use secp256k1::SECP256K1;
    use std::collections::BTreeMap;
    use uuid::Uuid;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn application_context_and_secret_commitment_invariants(
            namespace in "[a-zA-Z0-9._-]{1,32}",
            version in 1u16..=u16::MAX,
            app_bytes in prop::collection::vec(any::<u8>(), 0..256),
            secret in prop::collection::vec(any::<u8>(), 1..=256),
            flip_pos in 0usize..256usize,
        ) {
            let ctx = ApplicationContext::commit(namespace.clone(), version, &app_bytes).unwrap();
            prop_assert_eq!(ctx.commitment, sha256(&app_bytes));
            prop_assert!(ctx.validate().is_ok());

            // Version 0 and invalid characters fail validation.
            prop_assert!(ApplicationContext::commit(namespace, 0, &app_bytes).is_err());
            prop_assert!(ApplicationContext::commit("bad space".into(), version, &app_bytes).is_err());

            // SecretCommitment round-trip and tamper/bounds rejection.
            let commitment = SecretCommitment::from_secret(&secret).unwrap();
            prop_assert!(commitment.verify(&secret).is_ok());

            let mut tampered = secret.clone();
            let idx = flip_pos % tampered.len();
            tampered[idx] ^= 1;
            prop_assert!(commitment.verify(&tampered).is_err());

            prop_assert!(SecretCommitment::from_secret(&[]).is_err());
            prop_assert!(SecretCommitment::from_secret(&vec![0u8; MAX_SECRET_BYTES + 1]).is_err());
        }

        #[test]
        fn escrow_policy_ledger_and_command_response_round_trip(
            participant_sk in secret_key_strategy(),
            authority_sk in secret_key_strategy(),
            enclave_sk in secret_key_strategy(),
            recipient_sk in secret_key_strategy(),
            preimage in prop::collection::vec(any::<u8>(), 1..=64),
            secret_bytes in prop::collection::vec(any::<u8>(), 1..=64),
            encrypted_req in prop::collection::vec(any::<u8>(), 1..=128),
            sealed_bytes in prop::collection::vec(any::<u8>(), 1..=128),
            enclave_id in 1u32..=100u32,
            key_epoch in 1u64..=100u64,
        ) {
            prop_assume!(participant_sk.secret_bytes() != authority_sk.secret_bytes());
            prop_assume!(authority_sk.secret_bytes() != enclave_sk.secret_bytes());

            let part_pk = participant_sk.public_key(SECP256K1).serialize();
            let auth_pk = authority_sk.public_key(SECP256K1).serialize();
            let enclave_pk = enclave_sk.public_key(SECP256K1).serialize();
            let recipient_pk =
                PublicKeyBytes::new(&recipient_sk.public_key(SECP256K1).serialize()).unwrap();

            let escrow_ctx = EscrowContext {
                keygen_session_id: SessionId::new_v7(),
                user_id: UserId::new_v7(),
                escrow_id: Uuid::now_v7(),
                manifest_digest: [0x11; 32],
                application: ApplicationContext::commit("prop-app".into(), 1, b"terms").unwrap(),
            };
            let action = Action::ReleaseSecret {
                name: "s1".into(),
                recipient: Recipient {
                    encryption_public_key: recipient_pk,
                },
            };
            let policy = EscrowPolicy {
                schema_version: SCHEMA_VERSION,
                context: escrow_ctx.clone(),
                participant_public_key: PublicKeyBytes::new(&part_pk).unwrap(),
                verifier: None,
                secrets: BTreeMap::from([(
                    "s1".into(),
                    SecretCommitment::from_secret(&secret_bytes).unwrap(),
                )]),
                grants: BTreeMap::from([(
                    "release".into(),
                    ActionGrant {
                        preparation: PreparationPolicy::Single,
                        repetition: Repetition::Once,
                        unbound: false,
                        condition: Condition::HashlockSha256 {
                            commitment: sha256(&preimage),
                        },
                        operation: Permission::Exact {
                            action: action.clone(),
                        },
                    },
                )]),
            };
            let signed_policy =
                SignedEscrowPolicy::sign(policy, &participant_sk.secret_bytes()).unwrap();
            prop_assert!(signed_policy.verify(&escrow_ctx, &part_pk).is_ok());
            prop_assert!(signed_policy.verify(&escrow_ctx, &auth_pk).is_err());

            // Tampering policy breaks verification.
            let mut tampered_policy = signed_policy.clone();
            tampered_policy.policy.context.manifest_digest[0] ^= 1;
            prop_assert!(tampered_policy
                .verify(&tampered_policy.policy.context, &part_pk)
                .is_err());

            // Authorize + ExecutionLedger replay & conflict invariants.
            let attempt1 = ActionAttempt {
                attempt_id: Uuid::now_v7(),
                signing_session_id: None,
            };
            let attempt2 = ActionAttempt {
                attempt_id: Uuid::now_v7(),
                signing_session_id: None,
            };
            let good_proof = ConditionProof::HashlockPreimage {
                preimage: preimage.clone(),
            };
            let mut wrong_preimage = preimage;
            wrong_preimage[0] ^= 1;
            let bad_proof = ConditionProof::HashlockPreimage {
                preimage: wrong_preimage,
            };
            prop_assert!(signed_policy
                .authorize(&escrow_ctx, &part_pk, "release", &attempt1, &action, &bad_proof)
                .is_err());

            let verified1 = signed_policy
                .authorize(&escrow_ctx, &part_pk, "release", &attempt1, &action, &good_proof)
                .unwrap();
            let verified2 = signed_policy
                .authorize(&escrow_ctx, &part_pk, "release", &attempt2, &action, &good_proof)
                .unwrap();

            let mut ledger = ExecutionLedger::default();
            prop_assert_eq!(ledger.check(&verified1).unwrap(), ExecutionStatus::Fresh);
            prop_assert_eq!(
                ledger.record_success(&verified1).unwrap(),
                ExecutionStatus::Fresh
            );
            prop_assert_eq!(ledger.check(&verified1).unwrap(), ExecutionStatus::Replay);
            prop_assert_eq!(
                ledger.record_success(&verified1).unwrap(),
                ExecutionStatus::Replay
            );
            prop_assert!(ledger.check(&verified2).is_err());
            prop_assert!(ledger.record_success(&verified2).is_err());

            // EscrowCommand sign/verify/JSON round-trip and tamper rejection.
            let req_ctx = RequestContext {
                schema_version: SCHEMA_VERSION,
                operation: Operation::Execute,
                escrow: escrow_ctx,
                policy_digest: signed_policy.policy.digest().unwrap(),
                request_id: Uuid::now_v7(),
                action_id: Some("release".into()),
                attempt: Some(attempt1),
                keygen_session_id: None,
            };
            let cmd = EscrowCommand::sign(
                req_ctx.clone(),
                Payload::new(encrypted_req).unwrap(),
                &authority_sk.secret_bytes(),
            )
            .unwrap();
            let decoded_cmd: EscrowCommand =
                decode(&serde_json::to_vec(&cmd).unwrap()).unwrap();
            prop_assert!(decoded_cmd.verify(&req_ctx, &auth_pk).is_ok());
            prop_assert!(decoded_cmd.verify(&req_ctx, &part_pk).is_err());
            let mut tampered_cmd = decoded_cmd.clone();
            tampered_cmd.context.request_id = Uuid::now_v7();
            prop_assert!(tampered_cmd.verify(&tampered_cmd.context, &auth_pk).is_err());

            // EscrowResponse sign/verify/JSON round-trip and tamper rejection.
            let receipt_ctx = ReceiptContext {
                schema_version: SCHEMA_VERSION,
                enclave_id: EnclaveId::new(enclave_id),
                enclave_key_epoch: key_epoch,
                request: req_ctx,
                request_digest: cmd.digest().unwrap(),
            };
            let resp = EscrowResponse::sign(
                receipt_ctx.clone(),
                Payload::new(b"output".to_vec()).unwrap(),
                Payload::new(sealed_bytes).unwrap(),
                &enclave_sk.secret_bytes(),
            )
            .unwrap();
            let decoded_resp: EscrowResponse =
                decode(&serde_json::to_vec(&resp).unwrap()).unwrap();
            prop_assert!(decoded_resp.verify(&receipt_ctx, &enclave_pk).is_ok());
            prop_assert!(decoded_resp.verify(&receipt_ctx, &auth_pk).is_err());
            let mut tampered_resp = decoded_resp;
            tampered_resp.output = Payload::new(b"tampered".to_vec()).unwrap();
            prop_assert!(tampered_resp.verify(&receipt_ctx, &enclave_pk).is_err());
        }
    }
}
