use super::EnclaveSharedContext;
use keymeld_core::{
    authorization::{RegistrationEnvelope, SignedSessionManifest},
    protocol::{EnclaveError, ParticipantRegistrationData, ValidationError},
};

/// Shared by stateless admission and stateful key import, including restoration.
pub fn validate_registration(
    manifest: &SignedSessionManifest,
    participant: &ParticipantRegistrationData,
    enclave: &EnclaveSharedContext,
    current_epoch: Option<u64>,
) -> Result<RegistrationEnvelope, EnclaveError> {
    let invalid = |message: String| EnclaveError::Validation(ValidationError::Other(message));
    manifest.verify().map_err(|e| invalid(e.to_string()))?;
    let authorization = &participant.registration_authorization;
    authorization
        .verify(manifest, &participant.enclave_encrypted_data)
        .map_err(|e| invalid(e.to_string()))?;
    let context = &authorization.context;
    // A deposit sealed before its session existed names the manifest's deposit scope instead.
    let (scope_session_id, _) = manifest
        .registration_scope()
        .map_err(|e| invalid(e.to_string()))?;
    if context.keygen_session_id != scope_session_id
        || context.user_id != participant.user_id
        || context.enclave_id != enclave.enclave_id
        || current_epoch.is_some_and(|epoch| context.enclave_key_epoch != epoch)
        || context.auth_pubkey != participant.auth_pubkey
        || context.require_signing_approval != participant.require_signing_approval
    {
        return Err(invalid(
            "Registration context does not match participant or enclave".into(),
        ));
    }
    let decrypted = zeroize::Zeroizing::new(enclave.decrypt_with_ecies(
        &participant.enclave_encrypted_data,
        "participant registration",
    )?);
    let envelope: RegistrationEnvelope =
        serde_json::from_slice(&decrypted).map_err(|e| invalid(e.to_string()))?;
    // A deposit-scoped session takes only envelopes sealed as deposits, and no other session
    // takes them.
    envelope
        .verify_for(manifest)
        .map_err(|e| invalid(e.to_string()))?;
    if let Some(escrow) = &envelope.escrow {
        if !enclave.confidential_dispatch {
            return Err(invalid(
                "Generic escrow registration requires confidential transport".into(),
            ));
        }
        enclave
            .escrow_capabilities
            .require_escrow()
            .map_err(|e| invalid(e.to_string()))?;
        enclave.escrow_verifiers.validate_registration(
            crate::escrow_verifier::RegistrationView {
                manifest,
                policy: &escrow.policy,
                restoring: current_epoch.is_none(),
            },
        )?;
    }

    if serde_json::to_vec(&envelope.context).map_err(|e| invalid(e.to_string()))?
        != serde_json::to_vec(context).map_err(|e| invalid(e.to_string()))?
    {
        return Err(invalid(
            "Encrypted registration differs from authorized context".into(),
        ));
    }

    Ok(envelope)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use keymeld_core::{
        authorization::{
            RegistrationAuthorization, RegistrationContext, SessionAuthorizationManifest,
        },
        crypto::SecureCrypto,
        protocol::TaprootTweak,
        EnclaveId, SessionId, SessionSecret, UserId,
    };
    use secp256k1::{PublicKey, Secp256k1, SecretKey};
    use std::collections::BTreeMap;

    pub(crate) fn public_key(secret: &[u8; 32]) -> Vec<u8> {
        PublicKey::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_byte_array(*secret).unwrap(),
        )
        .serialize()
        .to_vec()
    }

    pub(crate) struct Fixture {
        pub manifest: SignedSessionManifest,
        pub participant: ParticipantRegistrationData,
        pub enclave: EnclaveSharedContext,
        pub session_secret: SessionSecret,
    }

    pub(crate) fn fixture() -> Fixture {
        let creator = [11; 32];
        let signer = [12; 32];
        let invite = [13; 32];
        let key = [14; 32];
        let enclave_key = [15; 32];
        let session_secret = SessionSecret::from_bytes([16; 32]);
        let session_id = SessionId::new_v7();
        let user_id = UserId::new_v7();
        let manifest = SignedSessionManifest::sign(
            SessionAuthorizationManifest {
                keygen_session_id: session_id.clone(),
                coordinator_user_id: user_id.clone(),
                creator_pubkey: public_key(&creator),
                signing_pubkey: public_key(&signer),
                session_public_key: SecureCrypto::derive_public_key_from_seed(
                    session_secret.as_bytes(),
                )
                .unwrap()
                .serialize()
                .to_vec(),
                participant_verifiers: BTreeMap::from([(user_id.clone(), public_key(&invite))]),
                timeout_secs: 300,
                max_signing_sessions: Some(5),
                encrypted_taproot_tweak: session_secret
                    .encrypt(
                        &serde_json::to_vec(&TaprootTweak::None).unwrap(),
                        "taproot_tweak",
                    )
                    .unwrap()
                    .to_hex()
                    .unwrap(),
                subset_definitions: Vec::new(),
                deposit_scope: None,
            },
            &creator,
        )
        .unwrap();
        let (_, auth) =
            SecureCrypto::derive_session_auth_keypair(&key, &session_id.to_string()).unwrap();
        let context = RegistrationContext {
            keygen_session_id: session_id,
            manifest_hash: manifest.digest().unwrap(),
            user_id: user_id.clone(),
            enclave_id: EnclaveId::new(1),
            enclave_key_epoch: 1,
            public_key: public_key(&key),
            auth_pubkey: auth.serialize().to_vec(),
            require_signing_approval: true,
        };
        let envelope = RegistrationEnvelope::new(context.clone(), &key).unwrap();
        let ciphertext = hex::encode(
            SecureCrypto::ecies_encrypt(
                &PublicKey::from_slice(&public_key(&enclave_key)).unwrap(),
                &serde_json::to_vec(&envelope).unwrap(),
            )
            .unwrap(),
        );
        let registration_authorization =
            RegistrationAuthorization::sign(&invite, context, &ciphertext).unwrap();
        Fixture {
            manifest,
            participant: ParticipantRegistrationData {
                user_id,
                auth_pubkey: auth.serialize().to_vec(),
                enclave_encrypted_data: ciphertext,
                require_signing_approval: true,
                registration_authorization,
            },
            enclave: EnclaveSharedContext::new(
                EnclaveId::new(1),
                public_key(&enclave_key),
                enclave_key.to_vec(),
                None,
                Default::default(),
            ),
            session_secret,
        }
    }

    #[test]
    fn authorized_registration_checks_epoch_at_admission_and_restores_original_proof() {
        let f = fixture();
        assert!(validate_registration(&f.manifest, &f.participant, &f.enclave, Some(1)).is_ok());
        assert!(validate_registration(&f.manifest, &f.participant, &f.enclave, Some(2)).is_err());
        assert!(validate_registration(&f.manifest, &f.participant, &f.enclave, None).is_ok());
    }

    #[test]
    fn enclave_rejects_outer_identity_auth_and_policy_substitution() {
        let f = fixture();
        let mut participant = f.participant.clone();
        participant.user_id = UserId::new_v7();
        assert!(validate_registration(&f.manifest, &participant, &f.enclave, Some(1)).is_err());
        participant = f.participant.clone();
        participant.auth_pubkey = public_key(&[21; 32]);
        assert!(validate_registration(&f.manifest, &participant, &f.enclave, Some(1)).is_err());
        participant = f.participant.clone();
        participant.require_signing_approval = false;
        assert!(validate_registration(&f.manifest, &participant, &f.enclave, Some(1)).is_err());
    }

    #[test]
    fn invitation_holder_cannot_import_a_key_without_matching_possession_proof() {
        let f = fixture();
        let mut participant = f.participant.clone();
        let envelope = RegistrationEnvelope {
            context: participant.registration_authorization.context.clone(),
            private_key: [22; 32].to_vec(),
            proof_signature: vec![0; 64],
            escrow: None,
            deposit: false,
        };
        participant.enclave_encrypted_data = hex::encode(
            SecureCrypto::ecies_encrypt(
                &PublicKey::from_slice(&f.enclave.public_key).unwrap(),
                &serde_json::to_vec(&envelope).unwrap(),
            )
            .unwrap(),
        );
        participant.registration_authorization = RegistrationAuthorization::sign(
            &[13; 32],
            envelope.context.clone(),
            &participant.enclave_encrypted_data,
        )
        .unwrap();
        assert!(validate_registration(&f.manifest, &participant, &f.enclave, Some(1)).is_err());
    }

    #[test]
    fn shared_secret_holder_cannot_authorize_their_own_key_or_swap_manifest() {
        let f = fixture();
        let mut participant = f.participant.clone();
        participant.registration_authorization = RegistrationAuthorization::sign(
            f.session_secret.as_bytes(),
            participant.registration_authorization.context.clone(),
            &participant.enclave_encrypted_data,
        )
        .unwrap();
        assert!(validate_registration(&f.manifest, &participant, &f.enclave, Some(1)).is_err());
        let mut swapped = f.manifest.manifest.clone();
        swapped.signing_pubkey = public_key(&[25; 32]);
        let swapped = SignedSessionManifest::sign(swapped, &[11; 32]).unwrap();
        assert!(validate_registration(&swapped, &f.participant, &f.enclave, Some(1)).is_err());
    }

    fn escrow_registration_fixture() -> Fixture {
        use keymeld_core::escrow::{
            Action, ActionGrant, ApplicationContext, Condition, EscrowContext, EscrowPolicy,
            EscrowRegistration, Permission, PreparationPolicy, PublicKeyBytes, Recipient,
            Repetition, SecretCommitment, SignedEscrowPolicy, SCHEMA_VERSION,
        };
        let f = fixture();
        let key = [14; 32];
        let invite = [13; 32];
        let ctx = f.participant.registration_authorization.context.clone();
        let escrow_ctx = EscrowContext {
            keygen_session_id: ctx.keygen_session_id.clone(),
            user_id: ctx.user_id.clone(),
            escrow_id: uuid::Uuid::now_v7(),
            manifest_digest: ctx.manifest_hash.clone().try_into().unwrap(),
            application: ApplicationContext::commit("reg-fault".into(), 1, b"scope").unwrap(),
        };
        let policy = SignedEscrowPolicy::sign(
            EscrowPolicy {
                schema_version: SCHEMA_VERSION,
                context: escrow_ctx,
                participant_public_key: PublicKeyBytes::new(&public_key(&key)).unwrap(),
                verifier: None,
                secrets: BTreeMap::from([(
                    "secret-a".into(),
                    SecretCommitment::from_secret(&[9; 32]).unwrap(),
                )]),
                grants: BTreeMap::from([(
                    "release".into(),
                    ActionGrant {
                        preparation: PreparationPolicy::Single,
                        repetition: Repetition::Once,
                        unbound: false,
                        condition: Condition::Unconditional,
                        operation: Permission::Exact {
                            action: Action::ReleaseSecret {
                                name: "secret-a".into(),
                                recipient: Recipient {
                                    encryption_public_key: PublicKeyBytes::new(&public_key(
                                        &[19; 32],
                                    ))
                                    .unwrap(),
                                },
                            },
                        },
                    },
                )]),
            },
            &key,
        )
        .unwrap();
        let escrow = EscrowRegistration {
            policy,
            secrets: BTreeMap::from([("secret-a".into(), vec![9; 32])]),
        };
        let envelope = RegistrationEnvelope::with_escrow(ctx.clone(), &key, escrow).unwrap();
        let ciphertext = hex::encode(
            SecureCrypto::ecies_encrypt(
                &PublicKey::from_slice(&f.enclave.public_key).unwrap(),
                &serde_json::to_vec(&envelope).unwrap(),
            )
            .unwrap(),
        );
        let registration_authorization =
            RegistrationAuthorization::sign(&invite, ctx, &ciphertext).unwrap();
        let mut participant = f.participant;
        participant.enclave_encrypted_data = ciphertext;
        participant.registration_authorization = registration_authorization;
        Fixture {
            manifest: f.manifest,
            participant,
            enclave: f.enclave,
            session_secret: f.session_secret,
        }
    }

    #[test]
    fn escrow_registration_rejects_non_confidential_transport_and_disabled_capabilities() {
        let mut f = escrow_registration_fixture();

        // 1. Non-confidential transport is rejected when escrow is present.
        f.enclave.confidential_dispatch = false;
        let err = validate_registration(&f.manifest, &f.participant, &f.enclave, Some(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("confidential transport"), "{err}");

        // 2. Disabled escrow_capabilities fails closed even over confidential transport.
        f.enclave.confidential_dispatch = true;
        f.enclave.escrow_capabilities =
            keymeld_core::escrow_capabilities::EscrowCapabilities::for_service(false);
        let err = validate_registration(&f.manifest, &f.participant, &f.enclave, Some(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Unsupported capability"), "{err}");

        // 3. Enabled capabilities over confidential transport succeeds.
        f.enclave.escrow_capabilities =
            keymeld_core::escrow_capabilities::EscrowCapabilities::for_service(true);
        assert!(validate_registration(&f.manifest, &f.participant, &f.enclave, Some(1)).is_ok());
    }

    #[test]
    fn registration_rejects_corrupt_hex_corrupt_ecies_and_non_json_envelope() {
        let f = fixture();
        let invite = [13; 32];
        let ctx = f.participant.registration_authorization.context.clone();

        // 1. Corrupt hex in enclave_encrypted_data.
        let mut bad_hex = f.participant.clone();
        bad_hex.enclave_encrypted_data = "zz-not-hex!".to_string();
        assert!(validate_registration(&f.manifest, &bad_hex, &f.enclave, Some(1)).is_err());

        // 2. Valid hex, validly signed by invite, but corrupt ECIES ciphertext.
        let mut bad_ecies = f.participant.clone();
        bad_ecies.enclave_encrypted_data = hex::encode(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        bad_ecies.registration_authorization = RegistrationAuthorization::sign(
            &invite,
            ctx.clone(),
            &bad_ecies.enclave_encrypted_data,
        )
        .unwrap();
        assert!(validate_registration(&f.manifest, &bad_ecies, &f.enclave, Some(1)).is_err());

        // 3. Valid ECIES ciphertext decrypting to non-JSON bytes.
        let mut non_json = f.participant.clone();
        non_json.enclave_encrypted_data = hex::encode(
            SecureCrypto::ecies_encrypt(
                &PublicKey::from_slice(&f.enclave.public_key).unwrap(),
                b"not valid json {{{",
            )
            .unwrap(),
        );
        non_json.registration_authorization =
            RegistrationAuthorization::sign(&invite, ctx, &non_json.enclave_encrypted_data)
                .unwrap();
        assert!(validate_registration(&f.manifest, &non_json, &f.enclave, Some(1)).is_err());
    }

    #[test]
    fn registration_rejects_inner_envelope_context_mismatch_with_outer_context() {
        let f = fixture();
        let invite = [13; 32];
        let key = [14; 32];
        let outer_ctx = f.participant.registration_authorization.context.clone();

        // Construct a valid inner RegistrationEnvelope whose context differs from outer_ctx
        // on enclave_id (so envelope.verify_for(manifest) succeeds, hitting the context equality check).
        let mut inner_ctx = outer_ctx.clone();
        inner_ctx.enclave_id = EnclaveId::new(outer_ctx.enclave_id.as_u32() + 10);
        let envelope = RegistrationEnvelope::new(inner_ctx, &key).unwrap();
        let ciphertext = hex::encode(
            SecureCrypto::ecies_encrypt(
                &PublicKey::from_slice(&f.enclave.public_key).unwrap(),
                &serde_json::to_vec(&envelope).unwrap(),
            )
            .unwrap(),
        );
        let mut participant = f.participant.clone();
        participant.enclave_encrypted_data = ciphertext;
        participant.registration_authorization = RegistrationAuthorization::sign(
            &invite,
            outer_ctx,
            &participant.enclave_encrypted_data,
        )
        .unwrap();

        let err = validate_registration(&f.manifest, &participant, &f.enclave, Some(1))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Encrypted registration differs from authorized context"),
            "{err}"
        );
    }
}
