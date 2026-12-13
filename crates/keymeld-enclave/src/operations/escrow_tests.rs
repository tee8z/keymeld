use super::*;
fn handle(
    completed: &Completed,
    context: &EnclaveSharedContext,
    command: &EscrowCommand,
    epoch: u64,
) -> Result<EscrowResponse, EnclaveError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(super::handle(completed, context, command, epoch))
}
use crate::musig::types::{BatchItemData, ParticipantSettings};
use crate::operations::registration::tests::{fixture as registration_fixture, public_key};
use keymeld_core::{
    authorization::SigningAuthorization,
    escrow::protocol::RequestContext,
    escrow::{
        ActionGrant, ApplicationContext, Condition, EscrowPolicy, Recipient, SecretCommitment,
    },
    protocol::{AdaptorConfig, EnclaveBatchItem, FinalizedData, SubsetDefinition},
    KeyMaterial,
};
use std::{sync::Arc, time::SystemTime};
use uuid::Uuid;

struct Fixture {
    completed: Completed,
    context: EnclaveSharedContext,
    user: UserId,
    maker: UserId,
    registration: Arc<EscrowRegistration>,
    signing: InitSigningSessionCommand,
}

fn fixture(exports: bool) -> Fixture {
    fixture_inner(exports, false)
}
fn fixture_inner(exports: bool, application: bool) -> Fixture {
    fixture_with_repetition(exports, application, false)
}
fn fixture_with_repetition(exports: bool, application: bool, repeat: bool) -> Fixture {
    fixture_with_preparation(exports, application, repeat, false)
}
fn fixture_with_preparation(
    exports: bool,
    application: bool,
    repeat: bool,
    renewable: bool,
) -> Fixture {
    fixture_with_grants(exports, application, repeat, renewable, vec![])
}
/// `extra` grants are added as given, after application mode converts the built-in ones.
fn fixture_with_grants(
    exports: bool,
    application: bool,
    repeat: bool,
    renewable: bool,
    extra: Vec<(&str, ActionGrant)>,
) -> Fixture {
    let original = registration_fixture();
    let user = original.participant.user_id;
    let maker = UserId::new_v7();
    let mut manifest = original.manifest.manifest;
    manifest.coordinator_user_id = maker.clone();
    manifest
        .participant_verifiers
        .insert(maker.clone(), public_key(&[17; 32]));
    manifest.subset_definitions = vec![SubsetDefinition {
        subset_id: Uuid::from_u128(3),
        participants: vec![user.clone(), maker.clone()],
    }];
    let manifest = SignedSessionManifest::sign(manifest, &[11; 32]).unwrap();
    let session = manifest.manifest.keygen_session_id.clone();
    let mut processor = MusigProcessor::new(
        &session,
        TaprootTweak::None,
        Some(2),
        vec![user.clone(), maker.clone()],
    );
    for (id, secret) in [(&user, [14; 32]), (&maker, [18; 32])] {
        processor
            .add_participant(
                id.clone(),
                secp256k1::PublicKey::from_slice(&public_key(&secret)).unwrap(),
            )
            .unwrap();
    }
    processor.session_metadata.subset_definitions = manifest.manifest.subset_definitions.clone();
    processor.session_metadata.authorization_manifest = Some(manifest.clone());
    processor.create_key_aggregation_context(&session).unwrap();
    processor.compute_subset_aggregates().unwrap();
    let item = EnclaveBatchItem {
        batch_item_id: Uuid::from_u128(1),
        encrypted_message: original
            .session_secret
            .encrypt(hex::encode([42; 32]).as_bytes(), "session_data")
            .unwrap()
            .to_hex()
            .unwrap(),
        encrypted_adaptor_configs: None,
        encrypted_taproot_tweak: original
            .session_secret
            .encrypt_value(&TaprootTweak::None, "session_data")
            .unwrap()
            .to_hex()
            .unwrap(),
        subset_id: None,
    };
    let signing_session_id = SessionId::new_v7();
    let signing = InitSigningSessionCommand {
        keygen_session_id: session.clone(),
        signing_session_id: signing_session_id.clone(),
        signing_authorization: SigningAuthorization::sign(
            &[12; 32],
            &session,
            &signing_session_id,
            60,
            std::slice::from_ref(&item),
        )
        .unwrap(),
        user_ids: vec![user.clone(), maker.clone()],
        encrypted_taproot_tweak: original
            .session_secret
            .encrypt_value(&TaprootTweak::None, "taproot_tweak")
            .unwrap()
            .to_hex()
            .unwrap(),
        expected_participant_count: 2,
        approval_signatures: vec![],
        batch_items: vec![item],
    };
    let scope = signing_scope(
        &processor.session_metadata,
        &original.session_secret,
        &signing,
        &user,
    )
    .unwrap();
    let context = EscrowContext {
        keygen_session_id: session.clone(),
        user_id: user.clone(),
        escrow_id: Uuid::now_v7(),
        manifest_digest: manifest.digest().unwrap().try_into().unwrap(),
        application: ApplicationContext::commit("document-signing".into(), 1, b"approved document")
            .unwrap(),
    };
    let condition = Condition::HashlockSha256 {
        commitment: escrow::sha256(&[6; 32]),
    };
    let mut grants = BTreeMap::from([(
        "sign".into(),
        ActionGrant {
            preparation: keymeld_core::escrow::PreparationPolicy::Single,
            repetition: escrow::Repetition::Once,
            unbound: false,
            condition: condition.clone(),
            operation: keymeld_core::escrow::Permission::Exact {
                action: Action::Sign { scope },
            },
        },
    )]);
    let recipient = Recipient {
        encryption_public_key: PublicKeyBytes::new(&public_key(&[19; 32])).unwrap(),
    };
    if exports {
        grants.insert(
            "secret".into(),
            ActionGrant {
                preparation: keymeld_core::escrow::PreparationPolicy::Single,
                repetition: escrow::Repetition::Once,
                unbound: false,
                condition: condition.clone(),
                operation: keymeld_core::escrow::Permission::Exact {
                    action: Action::ReleaseSecret {
                        name: "document-key".into(),
                        recipient: recipient.clone(),
                    },
                },
            },
        );
        grants.insert(
            "key".into(),
            ActionGrant {
                preparation: keymeld_core::escrow::PreparationPolicy::Single,
                repetition: escrow::Repetition::Once,
                unbound: false,
                condition,
                operation: keymeld_core::escrow::Permission::Exact {
                    action: Action::ReleaseSigningKey {
                        public_key: PublicKeyBytes::new(&public_key(&[14; 32])).unwrap(),
                        recipient,
                    },
                },
            },
        );
    }
    if application {
        for grant in grants.values_mut() {
            grant.condition = Condition::VerifierRule {
                rule: "document_approved".into(),
            };
            grant.operation = match grant.operation.exact().unwrap() {
                Action::Sign { .. } => escrow::Permission::Sign,
                Action::SignBip340 { .. } => escrow::Permission::SignBip340,
                Action::ReleaseSecret { name, recipient } => escrow::Permission::ReleaseSecret {
                    name: name.clone(),
                    recipient: recipient.clone(),
                },
                Action::ReleaseSigningKey {
                    public_key,
                    recipient,
                } => escrow::Permission::ReleaseSigningKey {
                    public_key: public_key.clone(),
                    recipient: recipient.clone(),
                },
            };
        }
    }
    if repeat {
        grants.get_mut("sign").unwrap().repetition =
            escrow::Repetition::RepeatIdenticalSigningScope;
    }
    if renewable {
        for id in ["secret", "key"] {
            grants.get_mut(id).unwrap().preparation =
                escrow::PreparationPolicy::RenewableIdenticalAction;
        }
    }
    for (id, grant) in extra {
        grants.insert(id.into(), grant);
    }
    let policy = SignedEscrowPolicy::sign(
        EscrowPolicy {
            verifier: application.then(|| escrow::VerifierPolicy {
                id: "document-approval".into(),
                version: 1,
                policy_data: Payload::new(b"document v1".to_vec()).unwrap(),
            }),
            schema_version: escrow::SCHEMA_VERSION,
            context,
            participant_public_key: PublicKeyBytes::new(&public_key(&[14; 32])).unwrap(),
            secrets: BTreeMap::from([(
                "document-key".into(),
                SecretCommitment::from_secret(&[7; 32]).unwrap(),
            )]),
            grants,
        },
        &[14; 32],
    )
    .unwrap();
    let registration = Arc::new(EscrowRegistration {
        policy,
        secrets: BTreeMap::from([("document-key".into(), vec![7; 32])]),
    });
    validate_registration(&manifest, &user, &public_key(&[14; 32]), &registration).unwrap();
    for (id, secret, escrow) in [
        (&user, vec![14; 32], Some(registration.clone())),
        (&maker, vec![18; 32], None),
    ] {
        let index = processor
            .session_metadata
            .get_all_participant_ids()
            .iter()
            .position(|candidate| candidate == id)
            .unwrap();
        processor
            .store_user_private_key(
                id,
                KeyMaterial::new(secret),
                index,
                id == &maker,
                ParticipantSettings {
                    escrow,
                    ..Default::default()
                },
            )
            .unwrap();
    }
    for (id, key, invite) in [(&user, [14; 32], [13; 32]), (&maker, [18; 32], [17; 32])] {
        let ctx = keymeld_core::authorization::RegistrationContext {
            keygen_session_id: session.clone(),
            manifest_hash: manifest.digest().unwrap(),
            user_id: id.clone(),
            enclave_id: original.enclave.enclave_id,
            enclave_key_epoch: 1,
            public_key: public_key(&key),
            auth_pubkey: public_key(&invite),
            require_signing_approval: false,
        };
        processor.session_metadata.registrations.insert(
            id.clone(),
            keymeld_core::authorization::RegistrationAuthorization::sign(&invite, ctx, "001122")
                .unwrap(),
        );
    }
    Fixture {
        completed: Completed::new(
            session,
            original.session_secret,
            None,
            SystemTime::now(),
            vec![],
            vec![],
            processor,
        ),
        context: original.enclave,
        user,
        maker,
        registration,
        signing,
    }
}

fn command<T: Serialize>(
    f: &Fixture,
    operation: Operation,
    action: Option<(&str, &ActionAttempt)>,
    request: &T,
) -> EscrowCommand {
    let context = RequestContext {
        schema_version: escrow::SCHEMA_VERSION,
        operation,
        escrow: f.registration.policy.policy.context.clone(),
        policy_digest: f.registration.policy.policy.digest().unwrap(),
        request_id: Uuid::now_v7(),
        action_id: action.map(|(id, _)| id.into()),
        attempt: action.map(|(_, attempt)| attempt.clone()),
        keygen_session_id: None,
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(request).unwrap());
    let encrypted = f
        .completed
        .session_secret()
        .encrypt(&plaintext, "escrow-request-v1")
        .unwrap();
    EscrowCommand::sign(
        context,
        Payload::new(encrypted.to_bytes().unwrap()).unwrap(),
        &[12; 32],
    )
    .unwrap()
}
fn bind(f: &Fixture) -> EscrowResponse {
    let command = command(
        f,
        Operation::Bind,
        None,
        &BindEscrowRequest {
            participant_policies: BTreeMap::new(),
            binding_data: Payload::default(),
            schema_version: escrow::SCHEMA_VERSION,
            policy: f.registration.policy.clone(),
            application_context: Payload::new(b"approved document".to_vec()).unwrap(),
        },
    );
    handle(&f.completed, &f.context, &command, 1).unwrap()
}
fn prepare(f: &Fixture, grant: &str) -> (EscrowResponse, ActionAttempt) {
    let action = f.registration.policy.policy.grants[grant]
        .operation
        .exact()
        .unwrap()
        .clone();
    let attempt = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: matches!(&action, Action::Sign { .. })
            .then(|| f.signing.signing_session_id.clone()),
    };
    let command = command(
        f,
        Operation::Prepare,
        Some((grant, &attempt)),
        &PrepareEscrowRequest {
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![],
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bind(f).sealed_state,
            action_id: grant.into(),
            attempt: attempt.clone(),
            action: Some(action),
        },
    );
    (
        handle(&f.completed, &f.context, &command, 1).unwrap(),
        attempt,
    )
}
fn execute_command(
    f: &Fixture,
    grant: &str,
    attempt: &ActionAttempt,
    receipt: Payload,
    proof: ConditionProof,
) -> EscrowCommand {
    command(
        f,
        Operation::Execute,
        Some((grant, attempt)),
        &ExecuteEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            prepared_receipt: receipt,
            proof,
        },
    )
}
fn proof() -> ConditionProof {
    ConditionProof::HashlockPreimage {
        preimage: vec![6; 32],
    }
}

#[test]
fn hashlock_unlocks_exact_musig_signing_without_exporting_any_secret() {
    let f = fixture(false);
    assert!(verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &f.signing
    )
    .is_err());
    let (prepared, attempt) = prepare(&f, "sign");
    let wrong = execute_command(
        &f,
        "sign",
        &attempt,
        prepared.sealed_state.clone(),
        ConditionProof::HashlockPreimage {
            preimage: vec![8; 32],
        },
    );
    assert!(handle(&f.completed, &f.context, &wrong, 1).is_err());
    assert!(verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &f.signing
    )
    .is_err());
    let cmd = execute_command(&f, "sign", &attempt, prepared.sealed_state, proof());
    let result = handle(&f.completed, &f.context, &cmd, 1).unwrap();
    result
        .verify(
            &ReceiptContext {
                schema_version: escrow::SCHEMA_VERSION,
                enclave_id: f.context.enclave_id,
                enclave_key_epoch: 1,
                request: cmd.context.clone(),
                request_digest: cmd.digest().unwrap(),
            },
            &f.context.public_key,
        )
        .unwrap();
    assert!(matches!(
        result.output.decode::<ExecutionOutput>().unwrap(),
        ExecutionOutput::SigningPermit { .. }
    ));
    verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &f.signing,
    )
    .unwrap();
    // Exercise the production MuSig nonce/partial/final-signature machinery.
    let mut signer = f
        .completed
        .musig_processor()
        .into_signing_processor(f.signing.signing_session_id.clone())
        .unwrap();
    let item = f.signing.batch_items[0].batch_item_id;
    signer
        .set_batch_items(BTreeMap::from([(
            item,
            BatchItemData {
                batch_item_id: item,
                message: vec![42; 32],
                adaptor_configs: vec![],
                adaptor_final_signatures: BTreeMap::new(),
                taproot_tweak: TaprootTweak::None,
                subset_id: None,
            },
        )]))
        .unwrap();
    let mut nonces = Vec::new();
    for user in [&f.user, &f.maker] {
        let participant = signer.get_user_session_data(user).unwrap();
        nonces.push((
            user.clone(),
            signer
                .generate_batch_nonces(
                    user,
                    participant.signer_index,
                    participant.private_key.as_ref().unwrap(),
                )
                .unwrap(),
        ));
    }
    for (user, nonces) in nonces {
        signer.store_batch_nonces(&user, nonces).unwrap();
    }
    signer.check_nonce_completion().unwrap();
    for user in [&f.user, &f.maker] {
        signer.finalize_batch_nonce_rounds(user).unwrap();
    }
    let partials = [&f.user, &f.maker]
        .into_iter()
        .map(|user| {
            (
                user.clone(),
                signer.get_user_batch_partial_signatures(user).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    for (user, partials) in partials {
        signer
            .add_batch_partial_signatures(&user, partials)
            .unwrap();
    }
    let aggregate = signer.get_aggregate_pubkey().unwrap();
    let results = signer.finalize_batch(&f.maker).unwrap();
    let FinalizedData::FinalSignature(signature) = &results[&item] else {
        panic!("expected ordinary generic signature")
    };
    let signature: [u8; 64] = signature.as_slice().try_into().unwrap();
    musig2::verify_single(aggregate, signature, [42; 32]).unwrap();
    let retry = handle(&f.completed, &f.context, &cmd, 1).unwrap();
    assert_eq!(
        serde_json::to_vec(&retry).unwrap(),
        serde_json::to_vec(&result).unwrap()
    );
    assert_eq!(
        f.completed
            .musig_processor()
            .get_user_session_data(&f.user)
            .unwrap()
            .private_key
            .unwrap()
            .as_bytes(),
        &[14; 32]
    );
}

#[test]
fn signing_permit_rejects_message_item_subset_tweak_adaptor_and_session_changes() {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    let cmd = execute_command(&f, "sign", &attempt, prepared.sealed_state, proof());
    handle(&f.completed, &f.context, &cmd, 1).unwrap();
    for variant in 0..7 {
        let mut changed = f.signing.clone();
        match variant {
            0 => {
                changed.batch_items[0].encrypted_message = f
                    .completed
                    .session_secret()
                    .encrypt(hex::encode([43; 32]).as_bytes(), "session_data")
                    .unwrap()
                    .to_hex()
                    .unwrap()
            }
            1 => changed.batch_items[0].batch_item_id = Uuid::now_v7(),
            2 => changed.batch_items[0].subset_id = Some(Uuid::from_u128(3)),
            3 => {
                changed.batch_items[0].encrypted_taproot_tweak = f
                    .completed
                    .session_secret()
                    .encrypt_value(&TaprootTweak::UnspendableTaproot, "session_data")
                    .unwrap()
                    .to_hex()
                    .unwrap()
            }
            4 => {
                changed.batch_items[0].encrypted_adaptor_configs = Some(
                    f.completed
                        .session_secret()
                        .encrypt_value(
                            &vec![AdaptorConfig::single(hex::encode(public_key(&[21; 32])))],
                            "adaptor_configs",
                        )
                        .unwrap()
                        .to_hex()
                        .unwrap(),
                )
            }
            5 => changed.signing_session_id = SessionId::new_v7(),
            _ => changed.batch_items.push(changed.batch_items[0].clone()),
        }
        assert!(
            verify_signing_batch(
                f.completed.musig_processor(),
                f.completed.session_secret(),
                &changed
            )
            .is_err(),
            "variant {variant}"
        );
    }
}

#[test]
fn generic_release_requires_separate_grant_and_encrypts_only_to_approved_recipient() {
    let f = fixture(true);
    for (grant, expected) in [("secret", [7; 32]), ("key", [14; 32])] {
        let (prepared, attempt) = prepare(&f, grant);
        let cmd = execute_command(&f, grant, &attempt, prepared.sealed_state, proof());
        let result = handle(&f.completed, &f.context, &cmd, 1).unwrap();
        let output: ExecutionOutput = result.output.decode().unwrap();
        let encrypted = match output {
            ExecutionOutput::ReleasedSecret {
                encrypted_secret, ..
            } => encrypted_secret,
            ExecutionOutput::ReleasedSigningKey { encrypted_key, .. } => encrypted_key,
            _ => panic!("expected explicitly approved release"),
        };
        let recipient = secp256k1::SecretKey::from_byte_array([19; 32]).unwrap();
        assert_eq!(
            SecureCrypto::ecies_decrypt(&recipient, encrypted.as_bytes()).unwrap(),
            expected
        );
        let operator = secp256k1::SecretKey::from_byte_array([12; 32]).unwrap();
        assert!(SecureCrypto::ecies_decrypt(&operator, encrypted.as_bytes()).is_err());
    }
    let sign_only = fixture(false);
    let binding = bind(&sign_only);
    let request = PrepareEscrowRequest {
        action_parameters: Payload::default(),
        prior_preparation_receipts: vec![],
        schema_version: escrow::SCHEMA_VERSION,
        binding_receipt: binding.sealed_state,
        action_id: "sign".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: None,
        },
        action: Some(Action::ReleaseSigningKey {
            public_key: sign_only
                .registration
                .policy
                .policy
                .participant_public_key
                .clone(),
            recipient: Recipient {
                encryption_public_key: PublicKeyBytes::new(&public_key(&[12; 32])).unwrap(),
            },
        }),
    };
    let cmd = command(
        &sign_only,
        Operation::Prepare,
        Some(("sign", &request.attempt)),
        &request,
    );
    assert!(handle(&sign_only.completed, &sign_only.context, &cmd, 1).is_err());
}

#[test]
fn sealed_receipt_restores_only_the_same_action_after_restart_and_cannot_be_forged_with_session_key(
) {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    let command = execute_command(&f, "sign", &attempt, prepared.sealed_state.clone(), proof());
    let executed = handle(&f.completed, &f.context, &command, 1).unwrap();
    *f.completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state
        .inner
        .lock()
        .unwrap() = SessionState::default();
    assert!(verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &f.signing
    )
    .is_err());
    let recovery = execute_command(
        &f,
        "sign",
        &attempt,
        executed.sealed_state.clone(),
        ConditionProof::None,
    );
    let restored = handle(&f.completed, &f.context, &recovery, 2).unwrap();
    assert_eq!(restored.context.enclave_key_epoch, 2);
    verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &f.signing,
    )
    .unwrap();
    let mut other_attempt = attempt.clone();
    other_attempt.signing_session_id = Some(SessionId::new_v7());
    let substituted = execute_command(
        &f,
        "sign",
        &other_attempt,
        executed.sealed_state,
        ConditionProof::None,
    );
    assert!(handle(&f.completed, &f.context, &substituted, 2).is_err());
    let fake = f
        .completed
        .session_secret()
        .encrypt(b"{}", "escrow_state_v1")
        .unwrap()
        .to_bytes()
        .unwrap();
    let forged = execute_command(&f, "sign", &attempt, Payload::new(fake).unwrap(), proof());
    assert!(handle(&f.completed, &f.context, &forged, 2).is_err());
    let replay = execute_command(&f, "sign", &attempt, prepared.sealed_state, proof());
    handle(&f.completed, &f.context, &replay, 2).unwrap();
}

#[test]
fn authority_context_receipt_and_action_attempt_substitution_fail_closed() {
    let f = fixture(true);
    let (prepared, attempt) = prepare(&f, "secret");
    let original = execute_command(
        &f,
        "secret",
        &attempt,
        prepared.sealed_state.clone(),
        proof(),
    );
    let mut wrong_authority = original.clone();
    wrong_authority.authorization = vec![0; 64];
    assert!(handle(&f.completed, &f.context, &wrong_authority, 1).is_err());
    handle(&f.completed, &f.context, &original, 1).unwrap();
    let mut changed = command(
        &f,
        Operation::Execute,
        Some(("secret", &attempt)),
        &ExecuteEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            prepared_receipt: prepared.sealed_state.clone(),
            proof: proof(),
        },
    );
    changed.context.request_id = original.context.request_id;
    changed = EscrowCommand::sign(changed.context, changed.encrypted_request, &[12; 32]).unwrap();
    assert!(handle(&f.completed, &f.context, &changed, 1).is_err());
    let mut changed_attempt = attempt.clone();
    changed_attempt.attempt_id = Uuid::now_v7();
    let cmd = execute_command(
        &f,
        "secret",
        &changed_attempt,
        prepared.sealed_state.clone(),
        proof(),
    );
    assert!(handle(&f.completed, &f.context, &cmd, 1).is_err());
    let mut corrupted = prepared.sealed_state.as_bytes().to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    let cmd = execute_command(
        &f,
        "secret",
        &attempt,
        Payload::new(corrupted).unwrap(),
        proof(),
    );
    assert!(handle(&f.completed, &f.context, &cmd, 1).is_err());
    let mut foreign = original.clone();
    foreign.context.escrow.application.commitment = [99; 32];
    foreign = EscrowCommand::sign(foreign.context, foreign.encrypted_request, &[12; 32]).unwrap();
    assert!(handle(&f.completed, &f.context, &foreign, 1).is_err());
}

#[test]
fn signed_recipient_binding_and_application_commitment_cannot_be_replaced() {
    let f = fixture(true);
    let bound = bind(&f);
    let attempt = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let mut action = f.registration.policy.policy.grants["secret"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let Action::ReleaseSecret { recipient, .. } = &mut action else {
        unreachable!()
    };
    recipient.encryption_public_key = PublicKeyBytes::new(&public_key(&[12; 32])).unwrap();
    let forged = PrepareEscrowRequest {
        action_parameters: Payload::default(),
        prior_preparation_receipts: vec![],
        schema_version: escrow::SCHEMA_VERSION,
        binding_receipt: bound.sealed_state,
        action_id: "secret".into(),
        attempt: attempt.clone(),
        action: Some(action),
    };
    let cmd = command(&f, Operation::Prepare, Some(("secret", &attempt)), &forged);
    assert!(handle(&f.completed, &f.context, &cmd, 1).is_err());
    let substituted = command(
        &f,
        Operation::Bind,
        None,
        &BindEscrowRequest {
            participant_policies: BTreeMap::new(),
            binding_data: Payload::default(),
            schema_version: escrow::SCHEMA_VERSION,
            policy: f.registration.policy.clone(),
            application_context: Payload::new(b"a different document".to_vec()).unwrap(),
        },
    );
    assert!(handle(&f.completed, &f.context, &substituted, 1).is_err());
}

#[test]
fn exhausted_preparation_cache_cannot_block_authorized_execution_or_recovery() {
    let f = fixture(true);
    let mut candidates = Vec::new();
    for permission in ["sign", "secret", "key"] {
        let (prepared, attempt) = prepare(&f, permission);
        candidates.push((permission, prepared, attempt));
    }
    // Executing a preparation releases that preparation's cached reply.
    let released: usize = candidates
        .iter()
        .map(|(_, prepared, _)| cached_reply_bytes(prepared))
        .sum();
    let unrelated = bind(&f);
    let escrow_state = &f
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state;
    {
        let mut state = escrow_state.inner.lock().unwrap();
        state.cached_response_bytes = MAX_REQUEST_CACHE_BYTES;
        // Represents arbitrary other participants and prior preparation history
        // exhausting both shared response bytes and this participant's request quota.
        for _ in 0..escrow::MAX_ACTIONS * 4 {
            state.requests.insert(
                (f.user.clone(), Uuid::now_v7()),
                (
                    [0; 32],
                    CachedRequest::Reply {
                        reply: Box::new(unrelated.clone()),
                        charge: f.context.response_budget.reserve(0).unwrap(),
                    },
                ),
            );
        }
    }
    let rebind = command(
        &f,
        Operation::Bind,
        None,
        &BindEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            policy: f.registration.policy.clone(),
            application_context: Payload::new(b"approved document".to_vec()).unwrap(),
            participant_policies: BTreeMap::new(),
            binding_data: Payload::default(),
        },
    );
    assert!(matches!(
        handle(&f.completed, &f.context, &rebind, 1),
        Err(EnclaveError::EscrowPreparationExhausted { .. })
    ));
    let held = f.context.response_budget.snapshot();
    let _other_sessions = f
        .context
        .response_budget
        .reserve(held.limit - held.used)
        .unwrap();
    assert_eq!(f.context.response_budget.snapshot().used, held.limit);
    let cached_count = escrow_state.inner.lock().unwrap().requests.len();
    for (permission, prepared, attempt) in candidates {
        let execute = execute_command(&f, permission, &attempt, prepared.sealed_state, proof());
        let original = handle(&f.completed, &f.context, &execute, 1).unwrap();
        let refreshed = handle(&f.completed, &f.context, &execute, 2).unwrap();
        assert_eq!(refreshed.output, original.output);
        assert_eq!(refreshed.sealed_state, original.sealed_state);
        let mut expected = original.context;
        expected.enclave_key_epoch = 2;
        refreshed.verify(&expected, &f.context.public_key).unwrap();
        // Fresh recovery request identities cannot grow the full response cache.
        for _ in 0..4 {
            let recovered = handle(
                &f.completed,
                &f.context,
                &execute_command(
                    &f,
                    permission,
                    &attempt,
                    original.sealed_state.clone(),
                    ConditionProof::None,
                ),
                2,
            )
            .unwrap();
            assert_eq!(recovered.output, original.output);
            assert_eq!(recovered.sealed_state, original.sealed_state);
        }
    }
    let state = escrow_state.inner.lock().unwrap();
    assert_eq!(state.requests.len(), cached_count);
    assert_eq!(
        state.cached_response_bytes,
        MAX_REQUEST_CACHE_BYTES - released
    );
    assert_eq!(state.execution_receipts.len(), 3);
    assert_eq!(state.executions.len(), 3);
    assert_eq!(state.permits.len(), 1);
}

#[test]
fn subset_tweak_must_match_the_actual_keygen_context_before_permit_lookup() {
    let f = fixture(false);
    let mut command = f.signing.clone();
    command.batch_items[0].subset_id = Some(Uuid::from_u128(3));
    command.batch_items[0].encrypted_taproot_tweak = f
        .completed
        .session_secret()
        .encrypt_value(&TaprootTweak::UnspendableTaproot, "session_data")
        .unwrap()
        .to_hex()
        .unwrap();
    let error = verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &command,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Subset escrow item tweak must equal"),
        "{error}"
    );
    assert!(f
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state
        .inner
        .lock()
        .unwrap()
        .permits
        .is_empty());
}

#[path = "escrow_verifier_tests.rs"]
mod verifier_tests;

/// The sealed binding as it was before it could record a deposit-scoped policy's session.
#[derive(Serialize)]
struct LegacyBinding<'a> {
    context: &'a EscrowContext,
    policy_digest: [u8; 32],
    enclave_id: keymeld_core::EnclaveId,
    participant_policy_digests: &'a BTreeMap<UserId, [u8; 32]>,
    application_state: &'a Payload,
}

#[test]
fn a_binding_sealed_before_session_naming_still_decodes_unchanged() {
    let binding = Binding {
        context: EscrowContext {
            keygen_session_id: SessionId::new_v7(),
            user_id: UserId::new_v7(),
            escrow_id: Uuid::now_v7(),
            manifest_digest: [2; 32],
            application: ApplicationContext::commit("document".into(), 1, b"terms").unwrap(),
        },
        policy_digest: [3; 32],
        enclave_id: keymeld_core::EnclaveId::new(1),
        participant_policy_digests: BTreeMap::from([(UserId::new_v7(), [4; 32])]),
        application_state: Payload::new(vec![5]).unwrap(),
        keygen_session_id: None,
    };
    let written_before = serde_json::to_vec(&LegacyBinding {
        context: &binding.context,
        policy_digest: binding.policy_digest,
        enclave_id: binding.enclave_id,
        participant_policy_digests: &binding.participant_policy_digests,
        application_state: &binding.application_state,
    })
    .unwrap();
    let stored: Binding = serde_json::from_slice(&written_before).unwrap();
    assert_eq!(stored, binding);
    assert_eq!(serde_json::to_vec(&stored).unwrap(), written_before);
    // A deposit-scoped session's binding records its session.
    let mut scoped = binding;
    scoped.keygen_session_id = Some(SessionId::new_v7());
    assert_ne!(serde_json::to_vec(&scoped).unwrap(), written_before);
    assert_eq!(
        serde_json::from_slice::<Binding>(&serde_json::to_vec(&scoped).unwrap()).unwrap(),
        scoped
    );
}

/// A state as the previous release sealed it: uncompressed JSON under the v1 label.
fn seal_v1(context: &EnclaveSharedContext, state: SealedState) -> Payload {
    let envelope = SealedEnvelope {
        schema_version: escrow::SCHEMA_VERSION,
        enclave_id: context.enclave_id,
        state,
    };
    let sealed = sealing_key(context)
        .unwrap()
        .encrypt(&serde_json::to_vec(&envelope).unwrap(), SEALED_STATE_V1)
        .unwrap()
        .to_bytes()
        .unwrap();
    Payload::new(sealed).unwrap()
}
fn unseal_prepared(context: &EnclaveSharedContext, sealed: &Payload) -> PreparedAction {
    match unseal(context, sealed).unwrap() {
        SealedState::Prepared { prepared } => Arc::unwrap_or_clone(prepared),
        other => panic!("expected a prepared state, got {other:?}"),
    }
}
fn sealed_label(sealed: &Payload) -> String {
    EncryptedData::from_bytes(sealed.as_bytes())
        .unwrap()
        .context
}

#[test]
fn compressed_sealed_state_round_trips_and_v1_states_still_execute() {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    assert_eq!(sealed_label(&prepared.sealed_state), SEALED_STATE);
    let state = unseal_prepared(&f.context, &prepared.sealed_state);
    let resealed = seal_state(
        &f.context,
        SealedState::Prepared {
            prepared: Arc::new(state.clone()),
        },
    )
    .unwrap();
    assert_eq!(unseal_prepared(&f.context, &resealed), state);

    // A receipt the previous release handed out before a redeploy.
    let legacy = seal_v1(
        &f.context,
        SealedState::Prepared {
            prepared: Arc::new(state.clone()),
        },
    );
    assert_eq!(sealed_label(&legacy), SEALED_STATE_V1);
    assert_eq!(unseal_prepared(&f.context, &legacy), state);
    let command = execute_command(&f, "sign", &attempt, legacy, proof());
    let executed = handle(&f.completed, &f.context, &command, 1).unwrap();
    assert_eq!(sealed_label(&executed.sealed_state), SEALED_STATE);
    verify_signing_batch(
        f.completed.musig_processor(),
        f.completed.session_secret(),
        &f.signing,
    )
    .unwrap();
}

#[test]
fn tampered_or_session_key_compressed_state_is_refused() {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    let mut corrupted = prepared.sealed_state.as_bytes().to_vec();
    let middle = corrupted.len() / 2;
    corrupted[middle] ^= 1;
    let corrupted = Payload::new(corrupted).unwrap();
    assert!(unseal(&f.context, &corrupted).is_err());
    let cmd = execute_command(&f, "sign", &attempt, corrupted, proof());
    assert!(handle(&f.completed, &f.context, &cmd, 1).is_err());

    // Both labels are bound to the enclave sealing key, not the session key.
    for (label, plaintext) in [
        (
            SEALED_STATE,
            miniz_oxide::deflate::compress_to_vec(b"{}", SEALED_STATE_DEFLATE_LEVEL),
        ),
        (SEALED_STATE_V1, b"{}".to_vec()),
    ] {
        let forged = f
            .completed
            .session_secret()
            .encrypt(&plaintext, label)
            .unwrap()
            .to_bytes()
            .unwrap();
        assert!(unseal(&f.context, &Payload::new(forged).unwrap()).is_err());
    }
    let unknown = sealing_key(&f.context)
        .unwrap()
        .encrypt(b"{}", "escrow_state_v0")
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(unseal(&f.context, &Payload::new(unknown).unwrap()).is_err());
}

#[test]
fn compressed_state_over_the_payload_limit_is_refused_before_decoding() {
    let f = fixture(false);
    let sealed = |plaintext: &[u8]| {
        let compressed =
            miniz_oxide::deflate::compress_to_vec(plaintext, SEALED_STATE_DEFLATE_LEVEL);
        let sealed = sealing_key(&f.context)
            .unwrap()
            .encrypt(&compressed, SEALED_STATE)
            .unwrap()
            .to_bytes()
            .unwrap();
        (compressed.len(), Payload::new(sealed).unwrap())
    };
    let (compressed, bomb) = sealed(&vec![b' '; escrow::MAX_PAYLOAD_BYTES + 1]);
    assert!(compressed < 16 * 1024);
    let error = unseal(&f.context, &bomb).unwrap_err().to_string();
    assert!(error.contains("size limit"), "{error}");
    // At the limit the state decompresses and fails only as JSON.
    let (_, largest) = sealed(&vec![b' '; escrow::MAX_PAYLOAD_BYTES]);
    let error = unseal(&f.context, &largest).unwrap_err().to_string();
    assert!(!error.contains("size limit"), "{error}");
}

/// A pool contract's permit for one of `players`: N+2 outcome transactions with adaptor
/// points, N+1 splits and N expiry splits, each listing all N+1 signers.
fn contract_scope(players: usize) -> (SigningScope, BTreeMap<UserId, [u8; 32]>) {
    let mut signers: Vec<ScopeSigner> = (0..=players)
        .map(|index| ScopeSigner {
            user_id: UserId::new_v7(),
            public_key: PublicKeyBytes::new(&public_key(&[index as u8 + 1; 32])).unwrap(),
        })
        .collect();
    signers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    let batch = (0..3 * players + 3)
        .map(|index| SigningItem {
            item_id: Uuid::now_v7(),
            message_digest: escrow::sha256(&index.to_le_bytes()),
            subset_id: None,
            signers: signers.clone(),
            tweak: KeyTweak::TaprootKeyPath,
            adaptor: if index < players + 2 {
                AdaptorContext::Single {
                    adaptor_id: Uuid::now_v7(),
                    point: PublicKeyBytes::new(&public_key(&[index as u8 + 100; 32])).unwrap(),
                }
            } else {
                AdaptorContext::None
            },
        })
        .collect();
    let digests = signers
        .iter()
        .map(|signer| {
            (
                signer.user_id.clone(),
                escrow::sha256(signer.public_key.as_bytes()),
            )
        })
        .collect();
    (
        SigningScope {
            session_tweak: KeyTweak::None,
            batch,
        },
        digests,
    )
}

#[test]
fn contract_scope_sealed_state_shrinks_for_large_pools() {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    let template = unseal_prepared(&f.context, &prepared.sealed_state);
    for players in [22, 25] {
        let (scope, digests) = contract_scope(players);
        let mut state = template.clone();
        state.action = Action::Sign { scope };
        Arc::make_mut(&mut state.binding).participant_policy_digests = digests;
        let state = SealedState::Prepared {
            prepared: Arc::new(state),
        };
        let v1 = seal_v1(&f.context, state.clone());
        let v2 = seal_state(&f.context, state).unwrap();
        assert_eq!(
            unseal_prepared(&f.context, &v2),
            unseal_prepared(&f.context, &v1)
        );
        // The Execute request the caller sends back, before the transport envelope.
        let request = |sealed: Payload| {
            serde_json::to_vec(&execute_command(&f, "sign", &attempt, sealed, proof()))
                .unwrap()
                .len()
        };
        let (v1_len, v2_len) = (v1.as_bytes().len(), v2.as_bytes().len());
        let (v1_request, v2_request) = (request(v1), request(v2));
        println!(
            "{players} players: sealed {v1_len} -> {v2_len} bytes, execute request {v1_request} -> {v2_request} bytes"
        );
        assert!(v2_len * 10 < v1_len, "{v1_len} -> {v2_len}");
        assert!(v2_request * 5 < v1_request, "{v1_request} -> {v2_request}");
    }
}

/// The coordinator's permit in a two-place pool of `players`: P(N,2) outcome transactions
/// with adaptor points and 2N+2 refund and expiry transactions list all N+1 signers, and
/// each outcome's two splits list the coordinator and that outcome's two winners.
fn two_place_scope(players: usize) -> SigningScope {
    let signers = contract_scope(players).0.batch[0].signers.clone();
    let outcomes = players * (players - 1);
    let item = |index: usize, signers: &[ScopeSigner], subset_id: Option<Uuid>| SigningItem {
        item_id: Uuid::now_v7(),
        message_digest: escrow::sha256(&index.to_le_bytes()),
        subset_id,
        signers: signers.to_vec(),
        tweak: KeyTweak::TaprootKeyPath,
        adaptor: if index < outcomes {
            AdaptorContext::Single {
                adaptor_id: Uuid::now_v7(),
                point: PublicKeyBytes::new(&public_key(&[(index % 250) as u8 + 1; 32])).unwrap(),
            }
        } else {
            AdaptorContext::None
        },
    };
    let full = (0..outcomes + 2 * players + 2).map(|index| item(index, &signers, None));
    let splits = (0..2 * outcomes).map(|index| {
        item(
            outcomes + 2 * players + 2 + index,
            &signers[..3],
            Some(Uuid::now_v7()),
        )
    });
    SigningScope {
        session_tweak: KeyTweak::None,
        batch: full.chain(splits).collect(),
    }
}

#[test]
fn a_two_place_pool_of_twenty_fits_one_permit_and_one_signing_request() {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    let mut state = unseal_prepared(&f.context, &prepared.sealed_state);
    let scope = two_place_scope(20);
    assert_eq!(scope.batch.len(), 1182);
    assert!(scope.batch.len() <= escrow::MAX_BATCH_ITEMS);
    state.action = Action::Sign {
        scope: scope.clone(),
    };
    let action = Payload::encode(&state.action).unwrap();
    let sealed = seal_state(
        &f.context,
        SealedState::Prepared {
            prepared: Arc::new(state),
        },
    )
    .unwrap();
    let restored = unseal_prepared(&f.context, &sealed);
    assert_eq!(restored.action, Action::Sign { scope });
    // A signing retry sends the scope as verifier parameters beside its prior receipt.
    let request = command(
        &f,
        Operation::Prepare,
        Some(("sign", &attempt)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bind(&f).sealed_state,
            action_id: "sign".into(),
            attempt: attempt.clone(),
            action: None,
            action_parameters: action,
            prior_preparation_receipts: vec![sealed],
        },
    );
    let size = serde_json::to_vec(&request).unwrap().len();
    println!("two places, 20 players: signing request {size} bytes");
    assert!(size + 64 * 1024 <= keymeld_core::confidential::MAX_PLAINTEXT_BYTES);
}

#[test]
fn trial_transition_shares_large_receipts_and_keeps_live_state_isolated() {
    let user = UserId::new_v7();
    let mut state = SessionState::default();
    for index in 0..32 {
        state.execution_receipts.insert(
            (user.clone(), format!("receipt-{index}")),
            Arc::new(Payload::new(vec![index as u8; 512 * 1024]).unwrap()),
        );
    }
    let key = (user, "receipt-0".to_string());
    let original_bytes = state.execution_receipts[&key].as_bytes().as_ptr();
    let mut next = state.transition();
    for (key, receipt) in &state.execution_receipts {
        assert_eq!(
            receipt.as_bytes().as_ptr(),
            next.execution_receipts[key].as_bytes().as_ptr(),
            "trial updates must not copy accumulated receipts"
        );
    }
    next.execution_receipts
        .insert(key.clone(), Arc::new(Payload::new(vec![99]).unwrap()));
    assert_eq!(
        state.execution_receipts[&key].as_bytes().as_ptr(),
        original_bytes
    );
    assert_eq!(state.execution_receipts[&key].as_bytes().len(), 512 * 1024);
    let observed = EscrowSessionState {
        inner: Mutex::new(state),
    };
    assert_eq!(
        observed.memory_usage().unwrap().receipt_bytes,
        16 * 1024 * 1024
    );
    let _busy = observed.inner.lock().unwrap();
    assert!(
        observed.memory_usage().is_none(),
        "diagnostics must not wait for protocol state"
    );
}

#[test]
fn preparation_reply_budget_is_shared_across_sessions_and_exact_retries_do_not_recharge() {
    use super::super::response_budget::ResponseBudget;
    let mut first = fixture(true);
    let mut second = fixture(true);
    let budget = Arc::new(ResponseBudget::new(MAX_CACHED_RESPONSE_BYTES));
    first.context.response_budget = budget.clone();
    second.context.response_budget = budget.clone();
    let bind_command = |f: &Fixture| {
        command(
            f,
            Operation::Bind,
            None,
            &BindEscrowRequest {
                participant_policies: BTreeMap::new(),
                binding_data: Payload::default(),
                schema_version: escrow::SCHEMA_VERSION,
                policy: f.registration.policy.clone(),
                application_context: Payload::new(b"approved document".to_vec()).unwrap(),
            },
        )
    };
    let initial = bind_command(&first);
    let reply = handle(&first.completed, &first.context, &initial, 1).unwrap();
    let retained = budget.snapshot().used;
    assert!(retained > 0 && retained < MAX_CACHED_RESPONSE_BYTES);
    assert_eq!(budget.snapshot().retained, retained);
    let cached = handle(&first.completed, &first.context, &initial, 1).unwrap();
    assert_eq!(cached.output, reply.output);
    assert_eq!(budget.snapshot().used, retained);
    let next = bind_command(&second);
    // Retryable, unlike a spent per-permission or per-session bound.
    assert!(matches!(
        handle(&second.completed, &second.context, &next, 1),
        Err(EnclaveError::EscrowPreparationBusy { .. })
    ));
    assert_eq!(budget.snapshot().used, retained);
    drop(first);
    assert_eq!(budget.snapshot().used, 0);
    handle(&second.completed, &second.context, &next, 1).unwrap();
    drop(second);
    assert_eq!(budget.snapshot().used, 0);
}

#[test]
fn a_committed_trial_keeps_the_live_policy_bindings_and_reply_cache() {
    let user = UserId::new_v7();
    let mut state = SessionState::default();
    state.bindings.insert(user.clone(), [1; 32]);
    state.cached_response_bytes = 4096;
    state
        .inflight_request_ids
        .insert((user.clone(), Uuid::now_v7()), [2; 32]);
    let mut trial = state.transition();
    assert!(
        trial.bindings.is_empty(),
        "a trial copied bindings it never commits"
    );
    let key = (user.clone(), "refund".to_string());
    trial
        .execution_receipts
        .insert(key.clone(), Arc::new(Payload::new(vec![3]).unwrap()));
    state.commit(trial);
    assert_eq!(state.execution_receipts[&key].as_bytes(), [3].as_slice());
    assert_eq!(state.bindings[&user], [1; 32]);
    assert_eq!(state.cached_response_bytes, 4096);
    assert_eq!(state.inflight_request_ids.len(), 1);
}

#[test]
fn an_executed_signing_action_shares_one_preparation_scope_binding_and_receipt() {
    let f = fixture(false);
    let (prepared, attempt) = prepare(&f, "sign");
    let execute = execute_command(&f, "sign", &attempt, prepared.sealed_state, proof());
    let executed = handle(&f.completed, &f.context, &execute, 1).unwrap();
    let escrow_state = &f
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state;
    let key = (f.user.clone(), "sign".to_string());
    let receipt = {
        let state = escrow_state.inner.lock().unwrap();
        let shared = &state.executions[&key].prepared;
        assert!(Arc::ptr_eq(&state.preparations[&key], shared));
        let permit = &state.permits[&(f.signing.signing_session_id.clone(), f.user.clone())];
        assert!(Arc::ptr_eq(&permit.prepared, shared));
        assert!(Arc::ptr_eq(
            &state.required_bindings[&f.user],
            &shared.binding
        ));
        state.execution_receipts[&key].clone()
    };
    // An exact retry answers from the canonical receipt and keeps it, not a fresh copy.
    let retry = handle(&f.completed, &f.context, &execute, 1).unwrap();
    assert_eq!(retry.sealed_state, executed.sealed_state);
    let state = escrow_state.inner.lock().unwrap();
    assert!(Arc::ptr_eq(&state.execution_receipts[&key], &receipt));
    let scope = scope_bytes(&state.executions[&key].prepared.action);
    drop(state);
    let usage = escrow_state.memory_usage().unwrap();
    assert!(scope > 0);
    assert_eq!(usage.scope_bytes, scope, "a shared scope counts once");
    assert!(usage.prepared_bytes > 0);
    assert!(usage.binding_bytes > 0);
}

/// Escrow states as sealed while each held its values directly.
#[derive(Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum ByValueState<'a> {
    Bound { binding: &'a Binding },
    Prepared { prepared: ByValuePrepared<'a> },
    Executed { executed: ByValueExecuted<'a> },
}
#[derive(Serialize)]
struct ByValuePrepared<'a> {
    binding: &'a Binding,
    action_id: &'a str,
    attempt: &'a ActionAttempt,
    action: &'a Action,
    application_state: &'a Payload,
    output: &'a Payload,
    predecessor: Option<[u8; 32]>,
    generation: u16,
}
impl<'a> From<&'a PreparedAction> for ByValuePrepared<'a> {
    fn from(prepared: &'a PreparedAction) -> Self {
        Self {
            binding: &prepared.binding,
            action_id: &prepared.action_id,
            attempt: &prepared.attempt,
            action: &prepared.action,
            application_state: &prepared.application_state,
            output: &prepared.output,
            predecessor: prepared.predecessor,
            generation: prepared.generation,
        }
    }
}
#[derive(Serialize)]
struct ByValueExecuted<'a> {
    prepared: ByValuePrepared<'a>,
    execution_digest: [u8; 32],
    original_request_id: Uuid,
    original_request_digest: [u8; 32],
    output: &'a ExecutionOutput,
}

#[test]
fn shared_escrow_states_seal_and_digest_exactly_as_by_value_states() {
    let f = fixture(false);
    let bound = bind(&f);
    let (prepared, attempt) = prepare(&f, "sign");
    let execute = execute_command(&f, "sign", &attempt, prepared.sealed_state, proof());
    let receipt = handle(&f.completed, &f.context, &execute, 1)
        .unwrap()
        .sealed_state;
    let SealedState::Bound { binding } = unseal(&f.context, &bound.sealed_state).unwrap() else {
        panic!("expected a bound state")
    };
    let SealedState::Executed { executed } = unseal(&f.context, &receipt).unwrap() else {
        panic!("expected an executed state")
    };
    let cases = [
        (
            SealedState::Bound {
                binding: binding.clone(),
            },
            ByValueState::Bound { binding: &binding },
        ),
        (
            SealedState::Prepared {
                prepared: executed.prepared.clone(),
            },
            ByValueState::Prepared {
                prepared: executed.prepared.as_ref().into(),
            },
        ),
        (
            SealedState::Executed {
                executed: executed.clone(),
            },
            ByValueState::Executed {
                executed: ByValueExecuted {
                    prepared: executed.prepared.as_ref().into(),
                    execution_digest: executed.execution_digest,
                    original_request_id: executed.original_request_id,
                    original_request_digest: executed.original_request_digest,
                    output: &executed.output,
                },
            },
        ),
    ];
    for (shared, by_value) in cases {
        let written = serde_json::to_vec(&shared).unwrap();
        assert_eq!(written, serde_json::to_vec(&by_value).unwrap());
        // A state sealed before sharing decodes and is written again unchanged.
        let decoded: SealedState = serde_json::from_slice(&written).unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), written);
    }
    assert_eq!(
        preparation_digest(&executed.prepared).unwrap(),
        authorization_digest(
            "escrow-prepared-action-v2",
            &ByValuePrepared::from(executed.prepared.as_ref())
        )
        .unwrap()
    );
}

#[test]
fn unseal_rejects_corrupt_deflate_truncated_header_wrong_enclave_and_wrong_schema() {
    let f = fixture(false);
    let (prepared, _) = prepare(&f, "sign");
    let state = SealedState::Prepared {
        prepared: Arc::new(unseal_prepared(&f.context, &prepared.sealed_state)),
    };
    let key = sealing_key(&f.context).unwrap();

    // 1. Corrupt deflate stream encrypted with the valid sealing key under v2 label.
    let bad_deflate = key
        .encrypt(&[0xff, 0x00, 0xfe, 0x01, 0xaa, 0xbb], SEALED_STATE)
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(unseal(&f.context, &Payload::new(bad_deflate).unwrap()).is_err());

    // 2. Truncated / empty header bytes fail EncryptedData decoding.
    for truncated in [vec![], vec![0u8; 4], vec![0u8; 11]] {
        assert!(unseal(&f.context, &Payload::new(truncated).unwrap()).is_err());
    }

    // Helper to seal an arbitrary SealedEnvelope under this enclave's real sealing key.
    let seal_envelope = |envelope: &SealedEnvelope| -> Payload {
        let json = serde_json::to_vec(envelope).unwrap();
        let compressed = miniz_oxide::deflate::compress_to_vec(&json, SEALED_STATE_DEFLATE_LEVEL);
        let bytes = key
            .encrypt(&compressed, SEALED_STATE)
            .unwrap()
            .to_bytes()
            .unwrap();
        Payload::new(bytes).unwrap()
    };

    // 3. Wrong enclave_id inside an authentically encrypted envelope.
    let wrong_enclave = seal_envelope(&SealedEnvelope {
        schema_version: escrow::SCHEMA_VERSION,
        enclave_id: keymeld_core::EnclaveId::new(f.context.enclave_id.as_u32() + 1),
        state: state.clone(),
    });
    let err = unseal(&f.context, &wrong_enclave).unwrap_err().to_string();
    assert!(err.contains("issuer or version"), "{err}");

    // 4. Wrong schema_version inside an authentically encrypted envelope.
    let wrong_schema = seal_envelope(&SealedEnvelope {
        schema_version: escrow::SCHEMA_VERSION + 1,
        enclave_id: f.context.enclave_id,
        state,
    });
    let err = unseal(&f.context, &wrong_schema).unwrap_err().to_string();
    assert!(err.contains("issuer or version"), "{err}");
}

#[test]
fn prepare_rejects_excess_or_corrupt_prior_receipts_and_renewal_limit() {
    let f = fixture_with_preparation(true, false, false, true);
    let binding_receipt = bind(&f).sealed_state;
    let action = f.registration.policy.policy.grants["secret"]
        .operation
        .exact()
        .unwrap()
        .clone();

    // 1. Corrupt prior_preparation_receipt is rejected.
    let attempt = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let corrupt_cmd = command(
        &f,
        Operation::Prepare,
        Some(("secret", &attempt)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: binding_receipt.clone(),
            action_id: "secret".into(),
            attempt: attempt.clone(),
            action: Some(action.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![Payload::new(b"corrupt-receipt".to_vec()).unwrap()],
        },
    );
    assert!(handle(&f.completed, &f.context, &corrupt_cmd, 1).is_err());

    // 2. Too many prior_preparation_receipts (> MAX_ACTIONS) rejected by validation.
    let too_many_cmd = command(
        &f,
        Operation::Prepare,
        Some(("secret", &attempt)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: binding_receipt.clone(),
            action_id: "secret".into(),
            attempt: attempt.clone(),
            action: Some(action.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![
                Payload::new(vec![1; 8]).unwrap();
                escrow::MAX_ACTIONS + 1
            ],
        },
    );
    let err = handle(&f.completed, &f.context, &too_many_cmd, 1)
        .unwrap_err()
        .to_string();
    assert!(err.contains("Too many prior preparations"), "{err}");

    // 3. Renewable preparations exhaust at MAX_PREPARATIONS_PER_ACTION (16).
    let mut prior: Option<Payload> = None;
    for _ in 0..escrow::MAX_PREPARATIONS_PER_ACTION {
        let next_attempt = ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: None,
        };
        let cmd = command(
            &f,
            Operation::Prepare,
            Some(("secret", &next_attempt)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: binding_receipt.clone(),
                action_id: "secret".into(),
                attempt: next_attempt.clone(),
                action: Some(action.clone()),
                action_parameters: Payload::default(),
                prior_preparation_receipts: prior.into_iter().collect(),
            },
        );
        let reply = handle(&f.completed, &f.context, &cmd, 1).unwrap();
        prior = Some(reply.sealed_state);
    }

    let overflow_attempt = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let overflow_cmd = command(
        &f,
        Operation::Prepare,
        Some(("secret", &overflow_attempt)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt,
            action_id: "secret".into(),
            attempt: overflow_attempt.clone(),
            action: Some(action),
            action_parameters: Payload::default(),
            prior_preparation_receipts: prior.into_iter().collect(),
        },
    );
    assert!(matches!(
        handle(&f.completed, &f.context, &overflow_cmd, 1),
        Err(EnclaveError::EscrowPreparationExhausted { .. })
    ));
}

#[tokio::test]
async fn concurrent_reservation_rejects_conflicts_and_wakes_identical_waiter_on_error() {
    let f = fixture(false);
    let bind_req = BindEscrowRequest {
        participant_policies: BTreeMap::new(),
        binding_data: Payload::default(),
        schema_version: escrow::SCHEMA_VERSION,
        policy: f.registration.policy.clone(),
        application_context: Payload::new(b"approved document".to_vec()).unwrap(),
    };
    let primary_cmd = command(&f, Operation::Bind, None, &bind_req);
    let primary_digest = primary_cmd.digest().unwrap();

    // Conflicting command for the same reservation key ("@bind") with different request_id/inputs.
    let conflicting_cmd = command(&f, Operation::Bind, None, &bind_req);
    assert_ne!(
        conflicting_cmd.digest().unwrap(),
        primary_digest,
        "fresh command must have distinct digest"
    );

    // Command reusing primary_cmd's request_id with modified payload (different digest).
    let mut reused_id_cmd = command(&f, Operation::Bind, None, &bind_req);
    reused_id_cmd.context.request_id = primary_cmd.context.request_id;
    let reused_id_cmd = EscrowCommand::sign(
        reused_id_cmd.context,
        reused_id_cmd.encrypted_request,
        &[12; 32],
    )
    .unwrap();
    assert_ne!(reused_id_cmd.digest().unwrap(), primary_digest);

    let escrow_state = f
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state
        .clone();
    let reservation_key = (f.user.clone(), "@bind".to_string());
    let request_key = (f.user.clone(), primary_cmd.context.request_id);

    // Install an active in-flight reservation matching primary_cmd.
    let reservation = {
        let mut state = escrow_state.inner.lock().unwrap();
        state
            .inflight_request_ids
            .insert(request_key.clone(), primary_digest);
        state.inflight.insert(
            reservation_key.clone(),
            (primary_digest, Arc::new(tokio::sync::Notify::new())),
        );
        Reservation {
            state: escrow_state.clone(),
            key: reservation_key,
            request_key,
            cache: None,
        }
    };

    // Conflicting in-flight inputs fail immediately.
    let conflict_err = super::handle(&f.completed, &f.context, &conflicting_cmd, 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(conflict_err.contains("different inputs"), "{conflict_err}");

    // Reused in-flight request_id with different inputs fails immediately.
    let reuse_err = super::handle(&f.completed, &f.context, &reused_id_cmd, 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        reuse_err.contains("reused with different inputs"),
        "{reuse_err}"
    );

    // Identical retry waits on the reservation's Notify and succeeds once the holder drops on error.
    let snapshot = EscrowSessionSnapshot::new(&f.completed);
    let waiter_ctx = f.context.clone();
    let waiter_cmd = primary_cmd.clone();
    let waiter =
        tokio::spawn(async move { handle_snapshot(&snapshot, &waiter_ctx, &waiter_cmd, 1).await });

    // Yield briefly so the waiter registers on Notify before releasing the reservation.
    tokio::task::yield_now().await;
    drop(reservation);

    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
        .await
        .expect("waiter must wake up when reservation drops")
        .unwrap()
        .expect("woken waiter should complete after prior attempt dropped");
    assert!(!reply.sealed_state.as_bytes().is_empty());
}

#[tokio::test]
async fn handle_snapshot_rejects_bound_operations_before_keygen_completes() {
    let f = fixture(false);
    let pre_keygen = EscrowSessionSnapshot::from_parts(
        &f.completed.session_id,
        f.completed.session_secret(),
        f.completed.musig_processor(),
        false,
    );

    // Bind is rejected before keygen completes.
    let bind_cmd = command(
        &f,
        Operation::Bind,
        None,
        &BindEscrowRequest {
            participant_policies: BTreeMap::new(),
            binding_data: Payload::default(),
            schema_version: escrow::SCHEMA_VERSION,
            policy: f.registration.policy.clone(),
            application_context: Payload::new(b"approved document".to_vec()).unwrap(),
        },
    );
    let err = handle_snapshot(&pre_keygen, &f.context, &bind_cmd, 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Before keygen completes"), "{err}");

    // Prepare for a bound (non-unbound) grant is rejected before keygen completes.
    let action = f.registration.policy.policy.grants["sign"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let attempt = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(f.signing.signing_session_id.clone()),
    };
    let prepare_cmd = command(
        &f,
        Operation::Prepare,
        Some(("sign", &attempt)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: Payload::new(vec![1]).unwrap(),
            action_id: "sign".into(),
            attempt: attempt.clone(),
            action: Some(action),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![],
        },
    );
    let err = handle_snapshot(&pre_keygen, &f.context, &prepare_cmd, 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Before keygen completes"), "{err}");

    // Execute for a bound (non-unbound) grant is also rejected before keygen completes.
    let execute_cmd = execute_command(
        &f,
        "sign",
        &attempt,
        Payload::new(vec![1]).unwrap(),
        proof(),
    );
    let err = handle_snapshot(&pre_keygen, &f.context, &execute_cmd, 1)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Before keygen completes"), "{err}");
}

#[test]
fn escrow_memory_accounting_and_operator_session_counts() {
    use crate::operations::{
        context_aware_session::ContextAwareSession,
        session_context::SessionContext,
        states::{KeygenStatus, OperatorStatus, SigningStatus},
        KeygenFailed, KeygenInitialized, SigningFailed, SigningInitialized,
    };

    let f = fixture(true);
    let user = f.user.clone();
    let maker = f.maker.clone();
    let key_bytes = PublicKeyBytes::new(&public_key(&[14; 32])).unwrap();
    let key_bytes_2 = PublicKeyBytes::new(&public_key(&[18; 32])).unwrap();
    let key_bytes_3 = PublicKeyBytes::new(&public_key(&[19; 32])).unwrap();

    // 1. cached_reply_bytes exact formula.
    let bind_resp = bind(&f);
    let fake_reply = EscrowResponse {
        context: bind_resp.context.clone(),
        output: Payload::new(vec![1u8; 10]).unwrap(),
        sealed_state: Payload::new(vec![2u8; 20]).unwrap(),
        enclave_signature: bind_resp.enclave_signature.clone(),
    };
    assert_eq!(
        cached_reply_bytes(&fake_reply),
        10 + 20 + REPLY_SIGNATURE_BYTES + CACHED_REPLY_OVERHEAD_BYTES
    );

    // 2. scope_bytes exact formulas for Sign (with and without adaptor) and SignBip340.
    let sign_action = Action::Sign {
        scope: SigningScope {
            session_tweak: KeyTweak::None,
            batch: vec![
                SigningItem {
                    item_id: Uuid::now_v7(),
                    message_digest: [1; 32],
                    subset_id: None,
                    signers: vec![
                        ScopeSigner {
                            user_id: user.clone(),
                            public_key: key_bytes.clone(),
                        },
                        ScopeSigner {
                            user_id: maker.clone(),
                            public_key: key_bytes_2.clone(),
                        },
                    ],
                    tweak: KeyTweak::None,
                    adaptor: AdaptorContext::None,
                },
                SigningItem {
                    item_id: Uuid::now_v7(),
                    message_digest: [2; 32],
                    subset_id: None,
                    signers: vec![
                        ScopeSigner {
                            user_id: user.clone(),
                            public_key: key_bytes.clone(),
                        },
                        ScopeSigner {
                            user_id: maker.clone(),
                            public_key: key_bytes_2,
                        },
                        ScopeSigner {
                            user_id: UserId::new_v7(),
                            public_key: key_bytes_3.clone(),
                        },
                    ],
                    tweak: KeyTweak::None,
                    adaptor: AdaptorContext::Single {
                        adaptor_id: Uuid::now_v7(),
                        point: key_bytes_3,
                    },
                },
            ],
        },
    };
    let expected_sign_bytes = (size_of::<SigningItem>() + 2 * (size_of::<ScopeSigner>() + 33))
        + (size_of::<SigningItem>() + 3 * (size_of::<ScopeSigner>() + 33) + 33);
    assert_eq!(scope_bytes(&sign_action), expected_sign_bytes);

    let bip340_action = Action::SignBip340 {
        scope: escrow::Bip340Scope {
            public_key: key_bytes,
            items: (0..3)
                .map(|i| Bip340Item {
                    item_id: Uuid::now_v7(),
                    digest: [i as u8; 32],
                })
                .collect(),
        },
    };
    assert_eq!(
        scope_bytes(&bip340_action),
        33 + 3 * size_of::<Bip340Item>()
    );

    // 3. EscrowSessionState::memory_usage exact accounting across all 8 fields.
    let escrow_state = Arc::new(EscrowSessionState::default());
    let binding = Arc::new(Binding {
        context: f.registration.policy.policy.context.clone(),
        policy_digest: [5; 32],
        enclave_id: f.context.enclave_id,
        participant_policy_digests: BTreeMap::from([(user.clone(), [1; 32]), (maker, [2; 32])]),
        application_state: Payload::new(vec![9u8; 11]).unwrap(),
        keygen_session_id: None,
    });
    let prepared = Arc::new(PreparedAction {
        binding: binding.clone(),
        action_id: "sign".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: Some(SessionId::new_v7()),
        },
        action: sign_action,
        application_state: Payload::new(vec![3u8; 7]).unwrap(),
        output: Payload::new(vec![4u8; 13]).unwrap(),
        predecessor: None,
        generation: 0,
    });
    let executed = Arc::new(ExecutedAction {
        prepared: prepared.clone(),
        execution_digest: [8; 32],
        original_request_id: Uuid::now_v7(),
        original_request_digest: [9; 32],
        output: ExecutionOutput::SigningPermit {
            signing_session_id: SessionId::new_v7(),
            scope_digest: [6; 32],
        },
    });
    {
        let mut st = escrow_state.inner.lock().unwrap();
        st.cached_response_bytes = 500;
        st.required_bindings.insert(user.clone(), binding);
        st.preparations
            .insert((user.clone(), "sign".into()), prepared.clone());
        st.executions
            .insert((user.clone(), "sign".into()), executed);
        st.execution_receipts.insert(
            (user.clone(), "sign".into()),
            Arc::new(Payload::new(vec![1u8; 19]).unwrap()),
        );
        st.permits.insert(
            (SessionId::new_v7(), user),
            SigningPermit {
                prepared: prepared.clone(),
            },
        );
    }
    let usage = escrow_state.memory_usage().unwrap();
    assert_eq!(usage.response_bytes, 500);
    assert_eq!(usage.preparations, 1);
    assert_eq!(usage.executions, 1);
    assert_eq!(usage.receipt_bytes, 19);
    assert_eq!(usage.permits, 1);
    assert_eq!(
        usage.prepared_bytes,
        size_of::<PreparedAction>() + 4 + 7 + 13
    );
    assert_eq!(usage.scope_bytes, expected_sign_bytes);
    assert_eq!(
        usage.binding_bytes,
        size_of::<Binding>() + 11 + 2 * (size_of::<UserId>() + 32)
    );

    // 4. EnclaveOperator::session_counts aggregates every session category and escrow usage.
    let operator = crate::operator::EnclaveOperator::new(f.context.enclave_id).unwrap();
    let shared_ctx = Arc::new(std::sync::RwLock::new(f.context.clone()));

    let sid_done_1 = SessionId::new_v7();
    let mut proc1 = MusigProcessor::new(&sid_done_1, TaprootTweak::None, None, vec![]);
    proc1.session_metadata.escrow_state = escrow_state;
    operator.sessions.insert(
        sid_done_1.clone(),
        ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Completed(Completed::new(
                sid_done_1.clone(),
                SessionSecret::new_random(),
                None,
                SystemTime::now(),
                vec![],
                vec![],
                proc1,
            ))),
            SessionContext::new_keygen(sid_done_1),
            shared_ctx.clone(),
        ),
    );

    // Second completed keygen with locked escrow_state so memory_usage() returns None.
    let sid_done_2 = SessionId::new_v7();
    let locked_escrow = Arc::new(EscrowSessionState::default());
    let mut proc2 = MusigProcessor::new(&sid_done_2, TaprootTweak::None, None, vec![]);
    proc2.session_metadata.escrow_state = locked_escrow.clone();
    operator.sessions.insert(
        sid_done_2.clone(),
        ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Completed(Completed::new(
                sid_done_2.clone(),
                SessionSecret::new_random(),
                None,
                SystemTime::now(),
                vec![],
                vec![],
                proc2,
            ))),
            SessionContext::new_keygen(sid_done_2),
            shared_ctx.clone(),
        ),
    );

    let sid_kg_failed = SessionId::new_v7();
    operator.sessions.insert(
        sid_kg_failed.clone(),
        ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Failed(KeygenFailed::new(
                sid_kg_failed.clone(),
                SystemTime::now(),
                "boom".into(),
            ))),
            SessionContext::new_keygen(sid_kg_failed),
            shared_ctx.clone(),
        ),
    );

    let sid_kg_reg = SessionId::new_v7();
    operator.sessions.insert(
        sid_kg_reg.clone(),
        ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Initialized(KeygenInitialized::new(
                sid_kg_reg.clone(),
            ))),
            SessionContext::new_keygen(sid_kg_reg),
            shared_ctx.clone(),
        ),
    );

    let sid_sig_fin = SessionId::new_v7();
    operator.sessions.insert(
        sid_sig_fin.clone(),
        ContextAwareSession::new(
            OperatorStatus::Signing(SigningStatus::Failed(SigningFailed::new(
                sid_sig_fin.clone(),
                SystemTime::now(),
                "done".into(),
            ))),
            SessionContext::new_signing(sid_sig_fin.clone(), SessionId::new_v7(), vec![]),
            shared_ctx.clone(),
        ),
    );

    let sid_sig_act = SessionId::new_v7();
    let sig_proc = MusigProcessor::new(&sid_sig_act, TaprootTweak::None, None, vec![]);
    operator.sessions.insert(
        sid_sig_act.clone(),
        ContextAwareSession::new(
            OperatorStatus::Signing(SigningStatus::Initialized(SigningInitialized::new(
                sid_sig_act.clone(),
                SessionSecret::new_random(),
                None,
                sig_proc,
            ))),
            SessionContext::new_signing(sid_sig_act, SessionId::new_v7(), vec![]),
            shared_ctx,
        ),
    );

    let _busy_guard = locked_escrow.inner.lock().unwrap();
    let counts = operator.session_counts();
    assert_eq!(counts.keygen_completed, 2);
    assert_eq!(counts.keygen_failed, 1);
    assert_eq!(counts.keygen_registering, 1);
    assert_eq!(counts.signing_finished, 1);
    assert_eq!(counts.signing_active, 1);
    assert_eq!(counts.escrow_unavailable, 1);
    assert_eq!(counts.escrow, usage);
}

#[test]
fn escrow_registration_tweak_scope_and_seal_state_boundaries() {
    let f = fixture(true);
    let metadata = f.completed.musig_processor().get_session_metadata_public();
    let manifest = metadata.authorization_manifest.as_ref().unwrap();
    let secret = f.completed.session_secret();

    // validate_registration rejects wrong participant key.
    assert!(
        validate_registration(manifest, &f.user, &public_key(&[99; 32]), &f.registration).is_err()
    );

    // decrypt_tweak exact 4096 boundary vs > 4096.
    let at_4096 = "00".repeat(2048);
    assert_eq!(at_4096.len(), 4096);
    let err_at = decrypt_tweak(&at_4096, secret, "taproot_tweak")
        .unwrap_err()
        .to_string();
    assert!(!err_at.contains("exceeds size limit"), "{err_at}");
    let over_4096 = "00".repeat(2049);
    let err_over = decrypt_tweak(&over_4096, secret, "taproot_tweak")
        .unwrap_err()
        .to_string();
    assert!(err_over.contains("exceeds size limit"), "{err_over}");

    // signing_scope: empty, exact MAX_BATCH_ITEMS, MAX_BATCH_ITEMS + 1.
    let mut empty_cmd = f.signing.clone();
    empty_cmd.batch_items.clear();
    assert!(signing_scope(metadata, secret, &empty_cmd, &f.user).is_err());

    let mut max_cmd = f.signing.clone();
    let template_item = max_cmd.batch_items[0].clone();
    max_cmd.batch_items = (0..escrow::MAX_BATCH_ITEMS)
        .map(|i| {
            let mut it = template_item.clone();
            it.batch_item_id = Uuid::from_u128((i as u128) + 100);
            it
        })
        .collect();
    assert_eq!(
        signing_scope(metadata, secret, &max_cmd, &f.user)
            .unwrap()
            .batch
            .len(),
        escrow::MAX_BATCH_ITEMS
    );
    let mut extra_item = template_item.clone();
    extra_item.batch_item_id = Uuid::from_u128(999_999);
    max_cmd.batch_items.push(extra_item);
    assert!(signing_scope(metadata, secret, &max_cmd, &f.user).is_err());

    // Duplicate item_id, encrypted_message length boundary (MAX_PAYLOAD_BYTES * 3),
    // encrypted_adaptor_configs length boundary (16384).
    let mut dup_cmd = f.signing.clone();
    dup_cmd.batch_items.push(template_item.clone());
    assert!(signing_scope(metadata, secret, &dup_cmd, &f.user)
        .unwrap_err()
        .to_string()
        .contains("Duplicate or oversized"));

    let mut msg_at = f.signing.clone();
    msg_at.batch_items[0].encrypted_message = "0".repeat(escrow::MAX_PAYLOAD_BYTES * 3);
    let err = signing_scope(metadata, secret, &msg_at, &f.user)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("Duplicate or oversized"), "{err}");

    let mut msg_over = f.signing.clone();
    msg_over.batch_items[0].encrypted_message = "0".repeat(escrow::MAX_PAYLOAD_BYTES * 3 + 2);
    let err = signing_scope(metadata, secret, &msg_over, &f.user)
        .unwrap_err()
        .to_string();
    assert!(err.contains("Duplicate or oversized"), "{err}");

    let mut adp_at = f.signing.clone();
    adp_at.batch_items[0].encrypted_adaptor_configs = Some("0".repeat(16384));
    let err = signing_scope(metadata, secret, &adp_at, &f.user)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("Duplicate or oversized"), "{err}");

    let mut adp_over = f.signing.clone();
    adp_over.batch_items[0].encrypted_adaptor_configs = Some("0".repeat(16386));
    let err = signing_scope(metadata, secret, &adp_over, &f.user)
        .unwrap_err()
        .to_string();
    assert!(err.contains("Duplicate or oversized"), "{err}");

    // Empty decrypted message rejected.
    let mut empty_msg = f.signing.clone();
    empty_msg.batch_items[0].encrypted_message = secret
        .encrypt(b"", "session_data")
        .unwrap()
        .to_hex()
        .unwrap();
    assert!(signing_scope(metadata, secret, &empty_msg, &f.user)
        .unwrap_err()
        .to_string()
        .contains("Invalid escrow message size"));

    // Adaptor configs: 1 valid Single without hints -> Ok; 2 Single -> Err; 1 Single with hints -> Err.
    let pt_hex = hex::encode(public_key(&[25; 32]));
    let enc_adaptors = |cfgs: &[AdaptorConfig]| {
        secret
            .encrypt(&serde_json::to_vec(cfgs).unwrap(), "adaptor_configs")
            .unwrap()
            .to_hex()
            .unwrap()
    };
    let cfg1 = AdaptorConfig::single(pt_hex.clone());
    let cfg2 = AdaptorConfig::single(pt_hex);
    let mut ok_adp = f.signing.clone();
    ok_adp.batch_items[0].encrypted_adaptor_configs =
        Some(enc_adaptors(std::slice::from_ref(&cfg1)));
    signing_scope(metadata, secret, &ok_adp, &f.user).unwrap();

    let mut two_adp = f.signing.clone();
    two_adp.batch_items[0].encrypted_adaptor_configs = Some(enc_adaptors(&[cfg1.clone(), cfg2]));
    assert!(signing_scope(metadata, secret, &two_adp, &f.user).is_err());

    let mut hint_adp = f.signing.clone();
    let cfg_hint = cfg1.with_hints(vec![keymeld_core::protocol::AdaptorHint::Hash(vec![1; 32])]);
    hint_adp.batch_items[0].encrypted_adaptor_configs =
        Some(enc_adaptors(std::slice::from_ref(&cfg_hint)));
    assert!(signing_scope(metadata, secret, &hint_adp, &f.user).is_err());

    // Non-subset item may override session tweak.
    let mut override_tweak = f.signing.clone();
    override_tweak.batch_items[0].subset_id = None;
    override_tweak.batch_items[0].encrypted_taproot_tweak = secret
        .encrypt_value(&TaprootTweak::UnspendableTaproot, "session_data")
        .unwrap()
        .to_hex()
        .unwrap();
    signing_scope(metadata, secret, &override_tweak, &f.user).unwrap();

    // seal_state exact MAX_PAYLOAD_BYTES succeeds; MAX_PAYLOAD_BYTES + 1 fails.
    let mut sized_binding = Binding {
        context: f.registration.policy.policy.context.clone(),
        policy_digest: [5; 32],
        enclave_id: f.context.enclave_id,
        participant_policy_digests: BTreeMap::new(),
        application_state: Payload::new(vec![0u8; 6_000_000]).unwrap(),
        keygen_session_id: None,
    };
    sized_binding.context.application.namespace = "a".to_string();
    let probe_env = SealedEnvelope {
        schema_version: escrow::SCHEMA_VERSION,
        enclave_id: f.context.enclave_id,
        state: SealedState::Bound {
            binding: Arc::new(sized_binding.clone()),
        },
    };
    let probe_len = serde_json::to_vec(&probe_env).unwrap().len();
    let needed = escrow::MAX_PAYLOAD_BYTES - probe_len;
    let extra_raw = (needed / 4) * 3;
    let rem = needed % 4;
    sized_binding.application_state = Payload::new(vec![0u8; 6_000_000 + extra_raw]).unwrap();
    sized_binding.context.application.namespace = "a".repeat(1 + rem);
    let exact_env = SealedEnvelope {
        schema_version: escrow::SCHEMA_VERSION,
        enclave_id: f.context.enclave_id,
        state: SealedState::Bound {
            binding: Arc::new(sized_binding.clone()),
        },
    };
    assert_eq!(
        serde_json::to_vec(&exact_env).unwrap().len(),
        escrow::MAX_PAYLOAD_BYTES
    );
    seal_state(
        &f.context,
        SealedState::Bound {
            binding: Arc::new(sized_binding.clone()),
        },
    )
    .unwrap();

    sized_binding.context.application.namespace.push('a');
    assert!(seal_state(
        &f.context,
        SealedState::Bound {
            binding: Arc::new(sized_binding),
        },
    )
    .unwrap_err()
    .to_string()
    .contains("exceeds size limit"));
}

#[tokio::test]
async fn escrow_internal_validators_ledger_installers_and_roster_checks() {
    let f = fixture_with_preparation(true, false, false, true);
    let policy = &f.registration.policy;
    let sign_action = policy.policy.grants["sign"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let secret_action = policy.policy.grants["secret"]
        .operation
        .exact()
        .unwrap()
        .clone();

    let binding = Arc::new(Binding {
        context: policy.policy.context.clone(),
        policy_digest: policy.policy.digest().unwrap(),
        enclave_id: f.context.enclave_id,
        participant_policy_digests: BTreeMap::new(),
        application_state: Payload::default(),
        keygen_session_id: None,
    });
    let bind_cmd = command(
        &f,
        Operation::Bind,
        None,
        &BindEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            policy: policy.clone(),
            application_context: Payload::new(b"approved document".to_vec()).unwrap(),
            participant_policies: BTreeMap::new(),
            binding_data: Payload::default(),
        },
    );

    // 1. validate_binding rejects each individual field mismatch.
    validate_binding(&binding, &bind_cmd).unwrap();
    let mut bad_ctx = (*binding).clone();
    bad_ctx.context.escrow_id = Uuid::now_v7();
    assert!(validate_binding(&bad_ctx, &bind_cmd).is_err());
    let mut bad_dig = (*binding).clone();
    bad_dig.policy_digest[0] ^= 1;
    assert!(validate_binding(&bad_dig, &bind_cmd).is_err());
    let mut bad_kg = (*binding).clone();
    bad_kg.keygen_session_id = Some(SessionId::new_v7());
    assert!(validate_binding(&bad_kg, &bind_cmd).is_err());

    // 2. validate_prepared rejects unauthorized predecessors and bad generation/predecessor pairs.
    let f_single = fixture(true);
    let single_pol = &f_single.registration.policy;
    let single_binding = Arc::new(Binding {
        context: single_pol.policy.context.clone(),
        policy_digest: single_pol.policy.digest().unwrap(),
        enclave_id: f_single.context.enclave_id,
        participant_policy_digests: BTreeMap::new(),
        application_state: Payload::default(),
        keygen_session_id: None,
    });
    let sign_att = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(SessionId::new_v7()),
    };
    let sign_cmd = command(
        &f_single,
        Operation::Prepare,
        Some(("sign", &sign_att)),
        &(),
    );
    let bad_sign_pred = PreparedAction {
        binding: single_binding.clone(),
        action_id: "sign".into(),
        attempt: sign_att,
        action: single_pol.policy.grants["sign"]
            .operation
            .exact()
            .unwrap()
            .clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: Some([1; 32]),
        generation: 1,
    };
    assert!(validate_prepared(&bad_sign_pred, &sign_cmd, single_pol).is_err());

    let sec_att = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let sec_cmd = command(
        &f_single,
        Operation::Prepare,
        Some(("secret", &sec_att)),
        &(),
    );
    let bad_sec_pred = PreparedAction {
        binding: single_binding.clone(),
        action_id: "secret".into(),
        attempt: sec_att.clone(),
        action: single_pol.policy.grants["secret"]
            .operation
            .exact()
            .unwrap()
            .clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: Some([1; 32]),
        generation: 1,
    };
    assert!(validate_prepared(&bad_sec_pred, &sec_cmd, single_pol).is_err());

    let bad_gen_no_pred = PreparedAction {
        predecessor: None,
        generation: 1,
        ..bad_sec_pred
    };
    assert!(validate_prepared(&bad_gen_no_pred, &sec_cmd, single_pol).is_err());

    let renew_att = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let renew_cmd = command(&f, Operation::Prepare, Some(("secret", &renew_att)), &());
    let exhausted_gen = PreparedAction {
        binding: binding.clone(),
        action_id: "secret".into(),
        attempt: renew_att.clone(),
        action: secret_action.clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: Some([1; 32]),
        generation: escrow::MAX_PREPARATIONS_PER_ACTION,
    };
    assert!(validate_prepared(&exhausted_gen, &renew_cmd, policy).is_err());

    // 3. install_preparation checks renewable execution freeze, same_action, successor chain,
    //    and non-renewable Sign repetition rules.
    let p_sec_0 = Arc::new(PreparedAction {
        binding: binding.clone(),
        action_id: "secret".into(),
        attempt: renew_att,
        action: secret_action.clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: None,
        generation: 0,
    });
    let p_sec_1 = Arc::new(PreparedAction {
        binding: binding.clone(),
        action_id: "secret".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: None,
        },
        action: secret_action.clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: Some(preparation_digest(&p_sec_0).unwrap()),
        generation: 1,
    });

    // Renewable execution freeze: select_for_execution=true with exact executed.prepared succeeds,
    // false fails, and different prepared fails.
    let mut st = SessionState::default();
    st.executions.insert(
        (f.user.clone(), "secret".into()),
        Arc::new(ExecutedAction {
            prepared: p_sec_0.clone(),
            execution_digest: [1; 32],
            original_request_id: Uuid::now_v7(),
            original_request_digest: [2; 32],
            output: ExecutionOutput::SigningPermit {
                signing_session_id: SessionId::new_v7(),
                scope_digest: [3; 32],
            },
        }),
    );
    install_preparation(&mut st, p_sec_0.clone(), policy, true).unwrap();
    assert!(install_preparation(&mut st, p_sec_0.clone(), policy, false).is_err());
    assert!(install_preparation(&mut st, p_sec_1.clone(), policy, true).is_err());

    // Same binding + different action rejected even when select_for_execution=true.
    let mut st = SessionState::default();
    st.preparations
        .insert((f.user.clone(), "secret".into()), p_sec_0.clone());
    let diff_action = Arc::new(PreparedAction {
        action: Action::ReleaseSecret {
            name: "document-key".into(),
            recipient: Recipient {
                encryption_public_key: PublicKeyBytes::new(&public_key(&[29; 32])).unwrap(),
            },
        },
        ..(*p_sec_1).clone()
    });
    assert!(install_preparation(&mut st, diff_action, policy, true).is_err());

    // Successor validation on renewable (select_for_execution=false): bad predecessor, bad gen,
    // same attempt_id all fail; valid successor succeeds.
    let bad_pred = Arc::new(PreparedAction {
        predecessor: Some([0; 32]),
        ..(*p_sec_1).clone()
    });
    assert!(install_preparation(&mut st, bad_pred, policy, false).is_err());
    let bad_gen = Arc::new(PreparedAction {
        generation: 2,
        ..(*p_sec_1).clone()
    });
    assert!(install_preparation(&mut st, bad_gen, policy, false).is_err());
    let same_att = Arc::new(PreparedAction {
        attempt: p_sec_0.attempt.clone(),
        ..(*p_sec_1).clone()
    });
    assert!(install_preparation(&mut st, same_att, policy, false).is_err());
    install_preparation(&mut st, p_sec_1, policy, false).unwrap();

    // Non-renewable Sign repetition in install_preparation: valid successor succeeds;
    // invalid successor, non-Sign, or same signing_session_id fails.
    let s1 = SessionId::new_v7();
    let s2 = SessionId::new_v7();
    let p_sign_0 = Arc::new(PreparedAction {
        binding: binding.clone(),
        action_id: "sign".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: Some(s1.clone()),
        },
        action: sign_action.clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: None,
        generation: 0,
    });
    let p_sign_1 = Arc::new(PreparedAction {
        binding: binding.clone(),
        action_id: "sign".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: Some(s2.clone()),
        },
        action: sign_action.clone(),
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: Some(preparation_digest(&p_sign_0).unwrap()),
        generation: 1,
    });
    let mut st = SessionState::default();
    st.preparations
        .insert((f.user.clone(), "sign".into()), p_sign_0.clone());
    assert!(install_preparation(
        &mut st,
        Arc::new(PreparedAction {
            predecessor: Some([0; 32]),
            ..(*p_sign_1).clone()
        }),
        policy,
        false,
    )
    .is_err());
    assert!(install_preparation(
        &mut st,
        Arc::new(PreparedAction {
            attempt: ActionAttempt {
                attempt_id: Uuid::now_v7(),
                signing_session_id: Some(s1.clone()),
            },
            ..(*p_sign_1).clone()
        }),
        policy,
        false,
    )
    .is_err());
    install_preparation(&mut st, p_sign_1.clone(), policy, false).unwrap();

    // 4. validate_live_execution and install_execution checks.
    let live_state = EscrowSessionState::default();
    let exec_0 = Arc::new(ExecutedAction {
        prepared: p_sign_0.clone(),
        execution_digest: [10; 32],
        original_request_id: Uuid::now_v7(),
        original_request_digest: [11; 32],
        output: ExecutionOutput::SigningPermit {
            signing_session_id: s1.clone(),
            scope_digest: [12; 32],
        },
    });
    live_state
        .inner
        .lock()
        .unwrap()
        .executions
        .insert((f.user.clone(), "sign".into()), exec_0.clone());

    let mut alt_sign_action = sign_action.clone();
    if let Action::Sign { ref mut scope } = alt_sign_action {
        scope.batch[0].message_digest = [0x99; 32];
    }
    let bad_live_cases = [
        PreparedAction {
            predecessor: None,
            ..(*p_sign_1).clone()
        },
        PreparedAction {
            action: secret_action,
            ..(*p_sign_1).clone()
        },
        PreparedAction {
            action: alt_sign_action.clone(),
            ..(*p_sign_1).clone()
        },
        PreparedAction {
            attempt: ActionAttempt {
                attempt_id: Uuid::now_v7(),
                signing_session_id: Some(s1.clone()),
            },
            ..(*p_sign_1).clone()
        },
    ];
    for candidate in &bad_live_cases {
        assert!(validate_live_execution(&live_state, candidate, policy).is_err());
    }
    validate_live_execution(&live_state, &p_sign_1, policy).unwrap();

    let mut st = SessionState::default();
    install_execution(&mut st, exec_0, policy).unwrap();
    // Same prepared with different execution_digest must fail.
    let diff_digest_exec = Arc::new(ExecutedAction {
        prepared: p_sign_0.clone(),
        execution_digest: [99; 32],
        original_request_id: Uuid::now_v7(),
        original_request_digest: [11; 32],
        output: ExecutionOutput::SigningPermit {
            signing_session_id: s1.clone(),
            scope_digest: [12; 32],
        },
    });
    assert!(install_execution(&mut st, diff_digest_exec, policy).is_err());
    for candidate in bad_live_cases {
        let bad_exec = Arc::new(ExecutedAction {
            prepared: Arc::new(candidate),
            execution_digest: [44; 32],
            original_request_id: Uuid::now_v7(),
            original_request_digest: [45; 32],
            output: ExecutionOutput::SigningPermit {
                signing_session_id: s2.clone(),
                scope_digest: [46; 32],
            },
        });
        assert!(install_execution(&mut st, bad_exec, policy).is_err());
    }

    // Permit collision on same signing_session_id under another action_id:
    // (a) same policy_digest, different action; (b) different policy_digest, same action.
    let permit_diff_action = Arc::new(ExecutedAction {
        prepared: Arc::new(PreparedAction {
            action_id: "sign-2".into(),
            action: alt_sign_action,
            ..(*p_sign_0).clone()
        }),
        execution_digest: [50; 32],
        original_request_id: Uuid::now_v7(),
        original_request_digest: [51; 32],
        output: ExecutionOutput::SigningPermit {
            signing_session_id: s1.clone(),
            scope_digest: [52; 32],
        },
    });
    assert!(install_execution(&mut st, permit_diff_action, policy).is_err());
    let mut diff_pol_binding = (*binding).clone();
    diff_pol_binding.policy_digest[0] ^= 0xff;
    let permit_diff_policy = Arc::new(ExecutedAction {
        prepared: Arc::new(PreparedAction {
            binding: Arc::new(diff_pol_binding),
            action_id: "sign-3".into(),
            ..(*p_sign_0).clone()
        }),
        execution_digest: [60; 32],
        original_request_id: Uuid::now_v7(),
        original_request_digest: [61; 32],
        output: ExecutionOutput::SigningPermit {
            signing_session_id: s1,
            scope_digest: [62; 32],
        },
    });
    assert!(install_execution(&mut st, permit_diff_policy, policy).is_err());

    // 5. validate_roster checks participant key mismatch, empty local set, and policy digest guard.
    let mut roster_binding = (*binding).clone();
    roster_binding
        .participant_policy_digests
        .insert(f.user.clone(), policy.policy.digest().unwrap());
    validate_roster(f.completed.musig_processor(), &roster_binding).unwrap();

    let mut wrong_digest_binding = roster_binding.clone();
    wrong_digest_binding
        .participant_policy_digests
        .insert(f.user.clone(), [0xff; 32]);
    assert!(validate_roster(f.completed.musig_processor(), &wrong_digest_binding).is_err());

    let snap_bad_key = EscrowSessionSnapshot::new(&f.completed);
    let mut bad_key_proc = snap_bad_key.processor;
    bad_key_proc
        .session_metadata
        .participant_public_keys
        .insert(
            f.user.clone(),
            secp256k1::PublicKey::from_slice(&public_key(&[99; 32])).unwrap(),
        );
    assert!(validate_roster(&bad_key_proc, &roster_binding).is_err());

    let snap_empty_local = EscrowSessionSnapshot::new(&f.completed);
    let mut empty_local_proc = snap_empty_local.processor;
    empty_local_proc.user_sessions.clear();
    let mut other_enclave_binding = roster_binding;
    other_enclave_binding.enclave_id = keymeld_core::EnclaveId::new(99);
    assert!(validate_roster(&empty_local_proc, &other_enclave_binding).is_err());

    // 6. verify_execution returns "Verifier evidence is required" for VerifierRule + None proof.
    let f_app = fixture_inner(true, true);
    let app_pol = &f_app.registration.policy;
    let app_manifest = f_app
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .authorization_manifest
        .as_ref()
        .unwrap();
    let app_sign_action = Action::Sign {
        scope: signing_scope(
            f_app
                .completed
                .musig_processor()
                .get_session_metadata_public(),
            f_app.completed.session_secret(),
            &f_app.signing,
            &f_app.user,
        )
        .unwrap(),
    };
    let app_prep = PreparedAction {
        binding: Arc::new(Binding {
            context: app_pol.policy.context.clone(),
            policy_digest: app_pol.policy.digest().unwrap(),
            enclave_id: f_app.context.enclave_id,
            participant_policy_digests: BTreeMap::new(),
            application_state: Payload::default(),
            keygen_session_id: None,
        }),
        action_id: "sign".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: Some(SessionId::new_v7()),
        },
        action: app_sign_action,
        application_state: Payload::default(),
        output: Payload::default(),
        predecessor: None,
        generation: 0,
    };
    let err = verify_execution(
        &f_app.context,
        app_manifest,
        app_pol,
        &app_prep,
        &ConditionProof::None,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("Verifier evidence is required"), "{err}");
}

#[tokio::test]
async fn handle_snapshot_session_checks_cache_epochs_budgets_and_execution_branches() {
    // 1. Session/scope checks (lines 1293, 1294) and policy mismatch (line 1338).
    let f = fixture(true);
    let make_bind_req = || BindEscrowRequest {
        schema_version: escrow::SCHEMA_VERSION,
        policy: f.registration.policy.clone(),
        application_context: Payload::new(b"approved document".to_vec()).unwrap(),
        participant_policies: BTreeMap::new(),
        binding_data: Payload::default(),
    };
    let sign_custom_cmd = |ctx: RequestContext, req: &BindEscrowRequest| {
        let pt = Zeroizing::new(serde_json::to_vec(req).unwrap());
        let enc = f
            .completed
            .session_secret()
            .encrypt(&pt, "escrow-request-v1")
            .unwrap();
        EscrowCommand::sign(
            ctx,
            Payload::new(enc.to_bytes().unwrap()).unwrap(),
            &[12; 32],
        )
        .unwrap()
    };

    // 1a. manifest.keygen_session_id != completed.session_id while command.session_id == completed.session_id.
    let alt_session = SessionId::new_v7();
    let alt_snap = EscrowSessionSnapshot::from_parts(
        &alt_session,
        f.completed.session_secret(),
        f.completed.musig_processor(),
        true,
    );
    let mut ctx_alt = RequestContext {
        schema_version: escrow::SCHEMA_VERSION,
        operation: Operation::Bind,
        escrow: f.registration.policy.policy.context.clone(),
        policy_digest: f.registration.policy.policy.digest().unwrap(),
        request_id: Uuid::now_v7(),
        action_id: None,
        attempt: None,
        keygen_session_id: Some(alt_session),
    };
    let cmd_alt = sign_custom_cmd(ctx_alt.clone(), &make_bind_req());
    assert!(handle_snapshot(&alt_snap, &f.context, &cmd_alt, 1)
        .await
        .unwrap_err()
        .to_string()
        .contains("belongs to another keygen session"));

    // 1b. command.context.escrow.keygen_session_id != scope_session_id while session_id matches.
    let snap = EscrowSessionSnapshot::new(&f.completed);
    ctx_alt.keygen_session_id = Some(f.completed.session_id.clone());
    ctx_alt.escrow.keygen_session_id = SessionId::new_v7();
    let cmd_wrong_scope = sign_custom_cmd(ctx_alt, &make_bind_req());
    assert!(handle_snapshot(&snap, &f.context, &cmd_wrong_scope, 1)
        .await
        .unwrap_err()
        .to_string()
        .contains("belongs to another keygen session"));

    // 1c. Policy mismatch: wrong policy_digest only, then wrong escrow_id only.
    let mut ctx_bad_dig = RequestContext {
        schema_version: escrow::SCHEMA_VERSION,
        operation: Operation::Bind,
        escrow: f.registration.policy.policy.context.clone(),
        policy_digest: [0xee; 32],
        request_id: Uuid::now_v7(),
        action_id: None,
        attempt: None,
        keygen_session_id: None,
    };
    let cmd_bad_dig = sign_custom_cmd(ctx_bad_dig.clone(), &make_bind_req());
    assert!(handle_snapshot(&snap, &f.context, &cmd_bad_dig, 1)
        .await
        .unwrap_err()
        .to_string()
        .contains("differs from registered immutable policy"));

    ctx_bad_dig.policy_digest = f.registration.policy.policy.digest().unwrap();
    ctx_bad_dig.escrow.escrow_id = Uuid::now_v7();
    let cmd_bad_escrow = sign_custom_cmd(ctx_bad_dig, &make_bind_req());
    assert!(handle_snapshot(&snap, &f.context, &cmd_bad_escrow, 1)
        .await
        .unwrap_err()
        .to_string()
        .contains("differs from registered immutable policy"));

    // 2. Cached Bind reply epoch fast-path (same epoch avoids re-signing) vs new epoch re-signs.
    let bind_cmd = command(&f, Operation::Bind, None, &make_bind_req());
    let bind_r1 = handle_snapshot(&snap, &f.context, &bind_cmd, 1)
        .await
        .unwrap();
    assert_eq!(bind_r1.context.enclave_key_epoch, 1);

    let mut no_key_ctx = f.context.clone();
    no_key_ctx.private_key.clear();
    let bind_r1_cached = handle_snapshot(&snap, &no_key_ctx, &bind_cmd, 1)
        .await
        .unwrap();
    assert_eq!(bind_r1_cached.enclave_signature, bind_r1.enclave_signature);

    let bind_r2 = handle_snapshot(&snap, &f.context, &bind_cmd, 2)
        .await
        .unwrap();
    assert_eq!(bind_r2.context.enclave_key_epoch, 2);

    // 3. Per-participant request budget filters by user_id (other user's entries do not block f.user),
    //    and session byte budget exact boundary + inflight multiplier.
    let f_budget = fixture(true);
    let snap_b = EscrowSessionSnapshot::new(&f_budget.completed);
    let escrow_st = &f_budget
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state;
    {
        let mut st = escrow_st.inner.lock().unwrap();
        let dummy_prep = Arc::new(PreparedAction {
            binding: Arc::new(Binding {
                context: f_budget.registration.policy.policy.context.clone(),
                policy_digest: [0; 32],
                enclave_id: f_budget.context.enclave_id,
                participant_policy_digests: BTreeMap::new(),
                application_state: Payload::default(),
                keygen_session_id: None,
            }),
            action_id: "secret".into(),
            attempt: ActionAttempt {
                attempt_id: Uuid::now_v7(),
                signing_session_id: None,
            },
            action: f_budget.registration.policy.policy.grants["secret"]
                .operation
                .exact()
                .unwrap()
                .clone(),
            application_state: Payload::default(),
            output: Payload::default(),
            predecessor: None,
            generation: 0,
        });
        for _ in 0..escrow::MAX_PREPARATION_REQUESTS_PER_PARTICIPANT {
            st.requests.insert(
                (f_budget.maker.clone(), Uuid::now_v7()),
                (
                    [0; 32],
                    CachedRequest::Executed {
                        prepared: dummy_prep.clone(),
                    },
                ),
            );
        }
        // Exact boundary with 0 inflight: cached + (0 + 1) * MAX_CACHED == MAX_REQUEST_CACHE_BYTES.
        st.cached_response_bytes = MAX_REQUEST_CACHE_BYTES - MAX_CACHED_RESPONSE_BYTES;
    }
    let bind_req_b = BindEscrowRequest {
        schema_version: escrow::SCHEMA_VERSION,
        policy: f_budget.registration.policy.clone(),
        application_context: Payload::new(b"approved document".to_vec()).unwrap(),
        participant_policies: BTreeMap::new(),
        binding_data: Payload::default(),
    };
    let b_ok = command(&f_budget, Operation::Bind, None, &bind_req_b);
    handle_snapshot(&snap_b, &f_budget.context, &b_ok, 1)
        .await
        .unwrap();

    // Exceeding by 2 bytes with 0 inflight -> EscrowPreparationExhausted.
    escrow_st.inner.lock().unwrap().cached_response_bytes =
        MAX_REQUEST_CACHE_BYTES - MAX_CACHED_RESPONSE_BYTES + 2;
    let b_over = command(&f_budget, Operation::Bind, None, &bind_req_b);
    assert!(matches!(
        handle_snapshot(&snap_b, &f_budget.context, &b_over, 1).await,
        Err(EnclaveError::EscrowPreparationExhausted { .. })
    ));

    // With 1 inflight entry, (1 + 1) * MAX_CACHED_RESPONSE_BYTES exceeds budget.
    {
        let mut st = escrow_st.inner.lock().unwrap();
        st.cached_response_bytes = MAX_REQUEST_CACHE_BYTES - 2 * MAX_CACHED_RESPONSE_BYTES + 2;
        st.inflight.insert(
            (f_budget.maker.clone(), "@bind".into()),
            ([1; 32], Arc::new(tokio::sync::Notify::new())),
        );
    }
    let b_inflight = command(&f_budget, Operation::Bind, None, &bind_req_b);
    assert!(matches!(
        handle_snapshot(&snap_b, &f_budget.context, &b_inflight, 1).await,
        Err(EnclaveError::EscrowPreparationExhausted { .. })
    ));
}

#[tokio::test]
async fn handle_snapshot_prepare_prior_receipts_fresh_attempts_and_execute_idempotency() {
    // 1. Bound prepare installs required_bindings; duplicate prior receipt rejected;
    //    non-repeating Sign & non-renewable ReleaseSecret reject prior self-receipts;
    //    sibling prior receipt succeeds on matching attempt and fails on different attempt;
    //    non-VerifierAuthorizedAttempts rejects second attempt without prior receipt.
    let f = fixture(true);
    let snap = EscrowSessionSnapshot::new(&f.completed);
    let bound = handle_snapshot(
        &snap,
        &f.context,
        &command(
            &f,
            Operation::Bind,
            None,
            &BindEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                policy: f.registration.policy.clone(),
                application_context: Payload::new(b"approved document".to_vec()).unwrap(),
                participant_policies: BTreeMap::new(),
                binding_data: Payload::default(),
            },
        ),
        1,
    )
    .await
    .unwrap();
    let sign_act = f.registration.policy.policy.grants["sign"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let sec_act = f.registration.policy.policy.grants["secret"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let key_act = f.registration.policy.policy.grants["key"]
        .operation
        .exact()
        .unwrap()
        .clone();

    let sec_att = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let prep_sec_cmd = command(
        &f,
        Operation::Prepare,
        Some(("secret", &sec_att)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state.clone(),
            action_id: "secret".into(),
            attempt: sec_att.clone(),
            action: Some(sec_act.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![],
        },
    );
    let prep_sec = handle_snapshot(&snap, &f.context, &prep_sec_cmd, 1)
        .await
        .unwrap();
    // Bound prepare installed required_bindings (kills !grant.unbound mutation).
    assert!(f
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state
        .inner
        .lock()
        .unwrap()
        .required_bindings
        .contains_key(&f.user));

    // Duplicate prior receipt for same permission rejected (line 1600).
    let dup_prior_cmd = command(
        &f,
        Operation::Prepare,
        Some(("key", &sec_att)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state.clone(),
            action_id: "key".into(),
            attempt: sec_att.clone(),
            action: Some(key_act.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![
                prep_sec.sealed_state.clone(),
                prep_sec.sealed_state.clone(),
            ],
        },
    );
    assert!(handle_snapshot(&snap, &f.context, &dup_prior_cmd, 1)
        .await
        .is_err());

    // Sibling prior receipt with different attempt rejected (line 1629), same attempt succeeds.
    let other_att = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let sibling_bad = command(
        &f,
        Operation::Prepare,
        Some(("key", &other_att)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state.clone(),
            action_id: "key".into(),
            attempt: other_att.clone(),
            action: Some(key_act.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![prep_sec.sealed_state.clone()],
        },
    );
    assert!(handle_snapshot(&snap, &f.context, &sibling_bad, 1)
        .await
        .unwrap_err()
        .to_string()
        .contains("Sibling preparation"));

    let sibling_ok = command(
        &f,
        Operation::Prepare,
        Some(("key", &sec_att)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state.clone(),
            action_id: "key".into(),
            attempt: sec_att.clone(),
            action: Some(key_act),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![prep_sec.sealed_state.clone()],
        },
    );
    handle_snapshot(&snap, &f.context, &sibling_ok, 1)
        .await
        .unwrap();

    // Non-renewable ReleaseSecret rejects renewal with prior receipt (line 1622) and rejects
    // fresh attempt without prior receipt (line 1655).
    let bad_sec_renew = command(
        &f,
        Operation::Prepare,
        Some(("secret", &other_att)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state.clone(),
            action_id: "secret".into(),
            attempt: other_att.clone(),
            action: Some(sec_act.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![prep_sec.sealed_state.clone()],
        },
    );
    assert!(handle_snapshot(&snap, &f.context, &bad_sec_renew, 1)
        .await
        .is_err());

    let bad_sec_fresh = command(
        &f,
        Operation::Prepare,
        Some(("secret", &other_att)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state.clone(),
            action_id: "secret".into(),
            attempt: other_att.clone(),
            action: Some(sec_act),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![],
        },
    );
    assert!(handle_snapshot(&snap, &f.context, &bad_sec_fresh, 1)
        .await
        .is_err());

    // Non-repeating Sign rejects renewal with prior receipt (line 1617).
    let sign_att1 = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(f.signing.signing_session_id.clone()),
    };
    let sign_att2 = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(SessionId::new_v7()),
    };
    let prep_sign1 = handle_snapshot(
        &snap,
        &f.context,
        &command(
            &f,
            Operation::Prepare,
            Some(("sign", &sign_att1)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound.sealed_state.clone(),
                action_id: "sign".into(),
                attempt: sign_att1.clone(),
                action: Some(sign_act.clone()),
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![],
            },
        ),
        1,
    )
    .await
    .unwrap();
    let bad_sign_retry = command(
        &f,
        Operation::Prepare,
        Some(("sign", &sign_att2)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound.sealed_state,
            action_id: "sign".into(),
            attempt: sign_att2.clone(),
            action: Some(sign_act),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![prep_sign1.sealed_state],
        },
    );
    assert!(handle_snapshot(&snap, &f.context, &bad_sign_retry, 1)
        .await
        .is_err());

    // Execute secret, verify recovery with non-None matching proof (line 1769) and idempotent
    // re-execution from Prepared receipt returns exact identical ECIES output (line 1804).
    let exec_sec_1 = handle_snapshot(
        &snap,
        &f.context,
        &execute_command(
            &f,
            "secret",
            &sec_att,
            prep_sec.sealed_state.clone(),
            proof(),
        ),
        1,
    )
    .await
    .unwrap();
    let exec_sec_recovered = handle_snapshot(
        &snap,
        &f.context,
        &execute_command(
            &f,
            "secret",
            &sec_att,
            exec_sec_1.sealed_state.clone(),
            proof(),
        ),
        1,
    )
    .await
    .unwrap();
    assert_eq!(exec_sec_recovered.output, exec_sec_1.output);

    let exec_sec_replay = handle_snapshot(
        &snap,
        &f.context,
        &execute_command(&f, "secret", &sec_att, prep_sec.sealed_state, proof()),
        1,
    )
    .await
    .unwrap();
    assert_eq!(exec_sec_replay.output, exec_sec_1.output);

    // 2. Renewable ReleaseSecret: renewing with SAME attempt_id rejected (line 1624);
    //    gen 1 execution with mismatched old.execution_digest hits line 1801 (kills line 1792, 1795).
    let f_ren = fixture_with_preparation(true, false, false, true);
    let snap_ren = EscrowSessionSnapshot::new(&f_ren.completed);
    let bound_ren = handle_snapshot(
        &snap_ren,
        &f_ren.context,
        &command(
            &f_ren,
            Operation::Bind,
            None,
            &BindEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                policy: f_ren.registration.policy.clone(),
                application_context: Payload::new(b"approved document".to_vec()).unwrap(),
                participant_policies: BTreeMap::new(),
                binding_data: Payload::default(),
            },
        ),
        1,
    )
    .await
    .unwrap();
    let ren_act = f_ren.registration.policy.policy.grants["secret"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let r_att0 = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let r_prep0 = handle_snapshot(
        &snap_ren,
        &f_ren.context,
        &command(
            &f_ren,
            Operation::Prepare,
            Some(("secret", &r_att0)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_ren.sealed_state.clone(),
                action_id: "secret".into(),
                attempt: r_att0.clone(),
                action: Some(ren_act.clone()),
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![],
            },
        ),
        1,
    )
    .await
    .unwrap();
    let same_att_renew = command(
        &f_ren,
        Operation::Prepare,
        Some(("secret", &r_att0)),
        &PrepareEscrowRequest {
            schema_version: escrow::SCHEMA_VERSION,
            binding_receipt: bound_ren.sealed_state.clone(),
            action_id: "secret".into(),
            attempt: r_att0.clone(),
            action: Some(ren_act.clone()),
            action_parameters: Payload::default(),
            prior_preparation_receipts: vec![r_prep0.sealed_state.clone()],
        },
    );
    assert!(
        handle_snapshot(&snap_ren, &f_ren.context, &same_att_renew, 1)
            .await
            .unwrap_err()
            .to_string()
            .contains("Renewal requires participant consent")
    );

    let r_att1 = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    let r_prep1 = handle_snapshot(
        &snap_ren,
        &f_ren.context,
        &command(
            &f_ren,
            Operation::Prepare,
            Some(("secret", &r_att1)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_ren.sealed_state,
                action_id: "secret".into(),
                attempt: r_att1.clone(),
                action: Some(ren_act),
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![r_prep0.sealed_state],
            },
        ),
        1,
    )
    .await
    .unwrap();
    let SealedState::Prepared {
        prepared: ren_p1_val,
    } = unseal(&f_ren.context, &r_prep1.sealed_state).unwrap()
    else {
        panic!()
    };
    f_ren
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state
        .inner
        .lock()
        .unwrap()
        .executions
        .insert(
            (f_ren.user.clone(), "secret".into()),
            Arc::new(ExecutedAction {
                prepared: ren_p1_val,
                execution_digest: [0xee; 32],
                original_request_id: Uuid::now_v7(),
                original_request_digest: [0xdd; 32],
                output: ExecutionOutput::SigningPermit {
                    signing_session_id: SessionId::new_v7(),
                    scope_digest: [0; 32],
                },
            }),
        );
    let err_ren_dig = handle_snapshot(
        &snap_ren,
        &f_ren.context,
        &execute_command(&f_ren, "secret", &r_att1, r_prep1.sealed_state, proof()),
        1,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err_ren_dig.contains("Permission already executed under another attempt or proof"),
        "{err_ren_dig}"
    );

    // 3. Verifier-backed Sign repetition (RepeatIdenticalSigningScope) + BIP340
    //    VerifierAuthorizedAttempts: kills lines 1618, 1656, 1796, 1797, 1804 (&&->||), 1848.
    struct LocalVerifier {
        sign_action: Action,
        bip340_key: PublicKeyBytes,
    }
    impl crate::escrow_verifier::EscrowVerifier for LocalVerifier {
        fn descriptor(&self) -> crate::escrow_verifier::VerifierDescriptor {
            crate::escrow_verifier::VerifierDescriptor {
                id: "document-approval".into(),
                version: 1,
            }
        }
        fn validate_registration(
            &self,
            _context: RegistrationView<'_>,
        ) -> Result<(), crate::escrow_verifier::VerificationError> {
            Ok(())
        }
        fn bind(
            &self,
            _context: BindView<'_>,
            _binding_data: &Payload,
        ) -> Result<Payload, crate::escrow_verifier::VerificationError> {
            Ok(Payload::default())
        }
        fn prepare<'a>(
            &'a self,
            context: PreparationView<'a>,
            _action_parameters: &'a Payload,
        ) -> crate::escrow_verifier::VerificationFuture<'a, VerifierPreparedAction> {
            let action = if context.permission_id == "bip" {
                Action::SignBip340 {
                    scope: escrow::Bip340Scope {
                        public_key: self.bip340_key.clone(),
                        items: vec![Bip340Item {
                            item_id: Uuid::now_v7(),
                            digest: [7; 32],
                        }],
                    },
                }
            } else {
                self.sign_action.clone()
            };
            Box::pin(async move {
                Ok(VerifierPreparedAction {
                    action,
                    application_state: Payload::default(),
                    output: Payload::default(),
                })
            })
        }
        fn verify_execution<'a>(
            &'a self,
            _context: ExecutionView<'a>,
            _prepared: &'a VerifierPreparedAction,
            _evidence: &'a Payload,
        ) -> crate::escrow_verifier::VerificationFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    let bip_grant = ActionGrant {
        preparation: PreparationPolicy::Single,
        repetition: Repetition::VerifierAuthorizedAttempts,
        unbound: false,
        condition: Condition::VerifierRule {
            rule: "document_approved".into(),
        },
        operation: escrow::Permission::SignBip340,
    };
    let mut f_v = fixture_with_grants(false, true, true, false, vec![("bip", bip_grant)]);
    let sign_scope_v = signing_scope(
        f_v.completed
            .musig_processor()
            .get_session_metadata_public(),
        f_v.completed.session_secret(),
        &f_v.signing,
        &f_v.user,
    )
    .unwrap();
    f_v.context.escrow_verifiers = Arc::new(
        crate::escrow_verifier::VerifierRegistry::new(vec![Arc::new(LocalVerifier {
            sign_action: Action::Sign {
                scope: sign_scope_v,
            },
            bip340_key: f_v
                .registration
                .policy
                .policy
                .participant_public_key
                .clone(),
        })])
        .unwrap(),
    );
    let snap_v = EscrowSessionSnapshot::new(&f_v.completed);
    let bound_v = handle_snapshot(
        &snap_v,
        &f_v.context,
        &command(
            &f_v,
            Operation::Bind,
            None,
            &BindEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                policy: f_v.registration.policy.clone(),
                application_context: Payload::new(b"approved document".to_vec()).unwrap(),
                participant_policies: BTreeMap::from([(
                    f_v.user.clone(),
                    f_v.registration.policy.clone(),
                )]),
                binding_data: Payload::default(),
            },
        ),
        1,
    )
    .await
    .unwrap();

    // 3a. VerifierAuthorizedAttempts rejects re-preparing the SAME attempt_id (kills line 1656).
    let bip_att = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: None,
    };
    handle_snapshot(
        &snap_v,
        &f_v.context,
        &command(
            &f_v,
            Operation::Prepare,
            Some(("bip", &bip_att)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_v.sealed_state.clone(),
                action_id: "bip".into(),
                attempt: bip_att.clone(),
                action: None,
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![],
            },
        ),
        1,
    )
    .await
    .unwrap();
    assert!(handle_snapshot(
        &snap_v,
        &f_v.context,
        &command(
            &f_v,
            Operation::Prepare,
            Some(("bip", &bip_att)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_v.sealed_state.clone(),
                action_id: "bip".into(),
                attempt: bip_att.clone(),
                action: None,
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![],
            },
        ),
        1,
    )
    .await
    .is_err());

    // 3b. RepeatIdenticalSigningScope rejects same signing_session_id (line 1618).
    let vs1 = f_v.signing.signing_session_id.clone();
    let vs2 = SessionId::new_v7();
    let v_att0 = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(vs1.clone()),
    };
    let v_prep0 = handle_snapshot(
        &snap_v,
        &f_v.context,
        &command(
            &f_v,
            Operation::Prepare,
            Some(("sign", &v_att0)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_v.sealed_state.clone(),
                action_id: "sign".into(),
                attempt: v_att0.clone(),
                action: None,
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![],
            },
        ),
        1,
    )
    .await
    .unwrap();

    let v_att_same_sid = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(vs1.clone()),
    };
    assert!(handle_snapshot(
        &snap_v,
        &f_v.context,
        &command(
            &f_v,
            Operation::Prepare,
            Some(("sign", &v_att_same_sid)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_v.sealed_state.clone(),
                action_id: "sign".into(),
                attempt: v_att_same_sid.clone(),
                action: None,
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![v_prep0.sealed_state.clone()],
            },
        ),
        1,
    )
    .await
    .is_err());

    // Valid gen 1 Sign preparation targeting vs2.
    let v_att1 = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(vs2.clone()),
    };
    let v_prep1 = handle_snapshot(
        &snap_v,
        &f_v.context,
        &command(
            &f_v,
            Operation::Prepare,
            Some(("sign", &v_att1)),
            &PrepareEscrowRequest {
                schema_version: escrow::SCHEMA_VERSION,
                binding_receipt: bound_v.sealed_state,
                action_id: "sign".into(),
                attempt: v_att1.clone(),
                action: None,
                action_parameters: Payload::default(),
                prior_preparation_receipts: vec![v_prep0.sealed_state.clone()],
            },
        ),
        1,
    )
    .await
    .unwrap();
    let SealedState::Prepared { prepared: vp0 } =
        unseal(&f_v.context, &v_prep0.sealed_state).unwrap()
    else {
        panic!()
    };
    let SealedState::Prepared { prepared: vp1 } =
        unseal(&f_v.context, &v_prep1.sealed_state).unwrap()
    else {
        panic!()
    };
    let ev_proof = || ConditionProof::VerifierEvidence {
        evidence: Payload::default(),
    };
    let vp1_digest =
        authorization_digest("escrow-verified-execution-v2", &(&*vp1, &ev_proof())).unwrap();

    // 3c. Seed executions with vp1 + mismatched execution_digest -> must hit line 1801
    //     (kills lines 1796, 1797).
    let v_escrow_st = &f_v
        .completed
        .musig_processor()
        .get_session_metadata_public()
        .escrow_state;
    v_escrow_st.inner.lock().unwrap().executions.insert(
        (f_v.user.clone(), "sign".into()),
        Arc::new(ExecutedAction {
            prepared: vp1,
            execution_digest: [0xee; 32],
            original_request_id: Uuid::now_v7(),
            original_request_digest: [0xdd; 32],
            output: ExecutionOutput::SigningPermit {
                signing_session_id: vs2.clone(),
                scope_digest: [0; 32],
            },
        }),
    );
    let err_sig_dig = handle_snapshot(
        &snap_v,
        &f_v.context,
        &execute_command(
            &f_v,
            "sign",
            &v_att1,
            v_prep1.sealed_state.clone(),
            ev_proof(),
        ),
        1,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err_sig_dig.contains("Permission already executed under another attempt or proof"),
        "{err_sig_dig}"
    );

    // 3d. Seed executions with vp0 (vs1) carrying vp1's execution_digest + execution_receipt:
    //     executing vp1 (vs2) must NOT return vp0's cached ExecutionOutput(vs1)
    //     (kills lines 1804 &&->|| and 1848 &&->||).
    {
        let mut st = v_escrow_st.inner.lock().unwrap();
        st.executions.insert(
            (f_v.user.clone(), "sign".into()),
            Arc::new(ExecutedAction {
                prepared: vp0,
                execution_digest: vp1_digest,
                original_request_id: Uuid::now_v7(),
                original_request_digest: [0xcc; 32],
                output: ExecutionOutput::SigningPermit {
                    signing_session_id: vs1,
                    scope_digest: [0; 32],
                },
            }),
        );
        st.execution_receipts.insert(
            (f_v.user.clone(), "sign".into()),
            Arc::new(Payload::new(vec![0xaa]).unwrap()),
        );
    }
    let exec_v1 = handle_snapshot(
        &snap_v,
        &f_v.context,
        &execute_command(&f_v, "sign", &v_att1, v_prep1.sealed_state, ev_proof()),
        1,
    )
    .await
    .unwrap();
    let out_v1: ExecutionOutput = exec_v1.output.decode().unwrap();
    match out_v1 {
        ExecutionOutput::SigningPermit {
            signing_session_id, ..
        } => assert_eq!(signing_session_id, vs2),
        other => panic!("expected SigningPermit for vs2, got {other:?}"),
    }
}
