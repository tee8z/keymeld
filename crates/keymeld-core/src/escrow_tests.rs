use super::*;
use protocol::*;
use secp256k1::{Secp256k1, SecretKey};

fn key(byte: u8) -> PublicKeyBytes {
    PublicKeyBytes::new(
        &PublicKey::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_byte_array([byte; 32]).unwrap(),
        )
        .serialize(),
    )
    .unwrap()
}
fn fixture() -> EscrowPolicy {
    let user = UserId::new_v7();
    let context = EscrowContext {
        keygen_session_id: SessionId::new_v7(),
        user_id: user.clone(),
        escrow_id: Uuid::now_v7(),
        manifest_digest: [1; 32],
        application: ApplicationContext::commit("document-escrow".into(), 1, b"exact-document")
            .unwrap(),
    };
    let scope = SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![SigningItem {
            item_id: Uuid::now_v7(),
            message_digest: sha256(b"approved-message"),
            subset_id: None,
            signers: vec![ScopeSigner {
                user_id: user,
                public_key: key(2),
            }],
            tweak: KeyTweak::None,
            adaptor: AdaptorContext::None,
        }],
    };
    EscrowPolicy {
        verifier: None,
        schema_version: crate::escrow::SCHEMA_VERSION,
        context,
        participant_public_key: key(2),
        secrets: BTreeMap::from([(
            "document-key".into(),
            SecretCommitment::from_secret(&[3; 32]).unwrap(),
        )]),
        grants: BTreeMap::from([
            (
                "sign".into(),
                ActionGrant {
                    preparation: crate::escrow::PreparationPolicy::Single,
                    repetition: crate::escrow::Repetition::Once,
                    unbound: false,
                    condition: Condition::HashlockSha256 {
                        commitment: sha256(&[4; 32]),
                    },
                    operation: Permission::Exact {
                        action: Action::Sign { scope },
                    },
                },
            ),
            (
                "release".into(),
                ActionGrant {
                    preparation: crate::escrow::PreparationPolicy::Single,
                    repetition: crate::escrow::Repetition::Once,
                    unbound: false,
                    condition: Condition::HashlockSha256 {
                        commitment: sha256(&[4; 32]),
                    },
                    operation: Permission::Exact {
                        action: Action::ReleaseSecret {
                            name: "document-key".into(),
                            recipient: Recipient {
                                encryption_public_key: key(5),
                            },
                        },
                    },
                },
            ),
        ]),
    }
}
fn signed() -> SignedEscrowPolicy {
    SignedEscrowPolicy::sign(fixture(), &[2; 32]).unwrap()
}
fn attempt(sign: bool) -> ActionAttempt {
    ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: sign.then(SessionId::new_v7),
    }
}
fn proof() -> ConditionProof {
    ConditionProof::HashlockPreimage {
        preimage: vec![4; 32],
    }
}
fn request_context(policy: &SignedEscrowPolicy, operation: Operation) -> RequestContext {
    let action = operation != Operation::Bind;
    RequestContext {
        schema_version: crate::escrow::SCHEMA_VERSION,
        operation,
        escrow: policy.policy.context.clone(),
        policy_digest: policy.policy.digest().unwrap(),
        request_id: Uuid::now_v7(),
        action_id: action.then(|| "sign".into()),
        attempt: action.then(|| attempt(true)),
        keygen_session_id: None,
    }
}

#[test]
fn policy_signature_and_expected_enrollment_bind_every_context() {
    let original = signed();
    let context = original.policy.context.clone();
    original.verify(&context, key(2).as_bytes()).unwrap();
    assert!(original.verify(&context, key(6).as_bytes()).is_err());
    let mut changed = original.clone();
    changed.policy.grants.get_mut("sign").unwrap().condition = Condition::Unconditional;
    assert!(changed.verify(&context, key(2).as_bytes()).is_err());
    let mut contexts = vec![context.clone(); 5];
    contexts[0].keygen_session_id = SessionId::new_v7();
    contexts[1].user_id = UserId::new_v7();
    contexts[2].escrow_id = Uuid::now_v7();
    contexts[3].manifest_digest[0] ^= 1;
    contexts[4].application.commitment[0] ^= 1;
    for wrong in contexts {
        assert!(original.verify(&wrong, key(2).as_bytes()).is_err());
    }
    let mut wrong = fixture();
    wrong.schema_version = SCHEMA_VERSION + 1;
    assert!(SignedEscrowPolicy::sign(wrong, &[2; 32]).is_err());
    assert!(SignedEscrowPolicy::sign(fixture(), &[6; 32]).is_err());
}

#[test]
fn hashlock_is_required_before_signing_or_export() {
    let signed = signed();
    for (id, sign) in [("sign", true), ("release", false)] {
        let grant = &signed.policy.grants[id];
        let attempt = attempt(sign);
        signed
            .authorize(
                &signed.policy.context,
                key(2).as_bytes(),
                id,
                &attempt,
                grant.operation.exact().unwrap(),
                &proof(),
            )
            .unwrap();
        for wrong in [
            ConditionProof::None,
            ConditionProof::HashlockPreimage {
                preimage: vec![9; 32],
            },
            ConditionProof::HashlockPreimage {
                preimage: vec![4; MAX_SECRET_BYTES + 1],
            },
        ] {
            assert!(signed
                .authorize(
                    &signed.policy.context,
                    key(2).as_bytes(),
                    id,
                    &attempt,
                    grant.operation.exact().unwrap(),
                    &wrong
                )
                .is_err());
        }
    }
}

#[test]
fn signing_permission_never_implies_key_or_secret_export() {
    let signed = signed();
    let key_export = Action::ReleaseSigningKey {
        public_key: key(2),
        recipient: Recipient {
            encryption_public_key: key(5),
        },
    };
    assert!(signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "sign",
            &attempt(false),
            &key_export,
            &proof()
        )
        .is_err());
    assert!(signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "release",
            &attempt(false),
            &key_export,
            &proof()
        )
        .is_err());
    let mut explicit = signed.policy.clone();
    explicit.grants.insert(
        "export-key".into(),
        ActionGrant {
            preparation: crate::escrow::PreparationPolicy::Single,
            repetition: crate::escrow::Repetition::Once,
            unbound: false,
            condition: Condition::HashlockSha256 {
                commitment: sha256(&[4; 32]),
            },
            operation: Permission::Exact {
                action: key_export.clone(),
            },
        },
    );
    let explicit = SignedEscrowPolicy::sign(explicit, &[2; 32]).unwrap();
    explicit
        .authorize(
            &explicit.policy.context,
            key(2).as_bytes(),
            "export-key",
            &attempt(false),
            &key_export,
            &proof(),
        )
        .unwrap();
    let mut substituted = key_export.clone();
    if let Action::ReleaseSigningKey { recipient, .. } = &mut substituted {
        recipient.encryption_public_key = key(6);
    }
    assert!(explicit
        .authorize(
            &explicit.policy.context,
            key(2).as_bytes(),
            "export-key",
            &attempt(false),
            &substituted,
            &proof()
        )
        .is_err());
}

#[test]
fn exact_batch_scope_rejects_message_subset_tweak_adaptor_and_batch_substitution() {
    let signed = signed();
    let action = signed.policy.grants["sign"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let Action::Sign { scope } = &action else {
        unreachable!()
    };
    let mut scopes = vec![scope.clone(); 7];
    scopes[0].batch[0].message_digest[0] ^= 1;
    scopes[1].batch[0].subset_id = Some(Uuid::now_v7());
    scopes[2].batch[0].tweak = KeyTweak::PlainScalar { scalar: [1; 32] };
    scopes[3].session_tweak = KeyTweak::TaprootKeyPath;
    scopes[4].batch[0].adaptor = AdaptorContext::Single {
        adaptor_id: Uuid::now_v7(),
        point: key(8),
    };
    scopes[5].batch[0].signers[0].public_key = key(7);
    scopes[6].batch.clear();
    for scope in scopes {
        assert!(signed
            .authorize(
                &signed.policy.context,
                key(2).as_bytes(),
                "sign",
                &attempt(true),
                &Action::Sign { scope },
                &proof()
            )
            .is_err());
    }
}

#[test]
fn scope_requires_real_canonical_distinct_signers_and_supported_tweaks() {
    let mut policy = fixture();
    let Action::Sign { scope } = policy
        .grants
        .get_mut("sign")
        .unwrap()
        .operation
        .exact_mut()
        .unwrap()
    else {
        unreachable!()
    };
    scope.batch[0].signers.push(ScopeSigner {
        user_id: UserId::new_v7(),
        public_key: key(7),
    });
    scope.batch[0]
        .signers
        .sort_by(|a, b| a.public_key.cmp(&b.public_key));
    policy.validate().unwrap();
    let mut reversed = policy.clone();
    let Action::Sign { scope } = reversed
        .grants
        .get_mut("sign")
        .unwrap()
        .operation
        .exact_mut()
        .unwrap()
    else {
        unreachable!()
    };
    scope.batch[0].signers.reverse();
    assert!(reversed.validate().is_err());
    let mut duplicate = policy.clone();
    let Action::Sign { scope } = duplicate
        .grants
        .get_mut("sign")
        .unwrap()
        .operation
        .exact_mut()
        .unwrap()
    else {
        unreachable!()
    };
    scope.batch.push(scope.batch[0].clone());
    assert!(duplicate.validate().is_err());
    let Action::Sign { scope } = policy
        .grants
        .get_mut("sign")
        .unwrap()
        .operation
        .exact_mut()
        .unwrap()
    else {
        unreachable!()
    };
    scope.batch[0].tweak = KeyTweak::XOnlyScalar { scalar: [255; 32] };
    assert!(policy.validate().is_err());
    assert!(PublicKeyBytes::new(&[0; 33]).is_err());
    assert!(PublicKeyBytes::new(
        &PublicKey::from_slice(key(2).as_bytes())
            .unwrap()
            .serialize_uncompressed()
    )
    .is_err());
}

#[test]
fn execution_replay_is_bound_to_action_policy_and_target_signing_session() {
    let signed = signed();
    let action = signed.policy.grants["sign"].operation.exact().unwrap();
    let id = attempt(true);
    let verified = signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "sign",
            &id,
            action,
            &proof(),
        )
        .unwrap();
    let mut ledger = ExecutionLedger::default();
    assert_eq!(
        ledger.record_success(&verified).unwrap(),
        ExecutionStatus::Fresh
    );
    assert_eq!(
        ledger.record_success(&verified).unwrap(),
        ExecutionStatus::Replay
    );
    let mut wrong = id.clone();
    wrong.signing_session_id = Some(SessionId::new_v7());
    let changed = signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "sign",
            &wrong,
            action,
            &proof(),
        )
        .unwrap();
    assert!(ledger.record_success(&changed).is_err());
    let changed = signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "sign",
            &attempt(true),
            action,
            &proof(),
        )
        .unwrap();
    assert!(ledger.record_success(&changed).is_err());
    assert!(signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "sign",
            &attempt(false),
            action,
            &proof()
        )
        .is_err());
    assert!(signed
        .authorize(
            &signed.policy.context,
            key(2).as_bytes(),
            "release",
            &attempt(true),
            signed.policy.grants["release"].operation.exact().unwrap(),
            &proof()
        )
        .is_err());
}

#[test]
fn registration_checks_exact_secret_inventory_without_debug_leaks() {
    let mut registration = EscrowRegistration {
        policy: signed(),
        secrets: BTreeMap::from([("document-key".into(), vec![3; 32])]),
    };
    registration
        .verify(&registration.policy.policy.context, key(2).as_bytes())
        .unwrap();
    let dump = format!("{registration:?}");
    assert!(dump.contains("[REDACTED]"));
    assert!(!dump.contains("3, 3, 3, 3"));
    registration.secrets.get_mut("document-key").unwrap()[0] = 1;
    assert!(registration.validate_secret_commitments().is_err());
    registration
        .secrets
        .insert("document-key".into(), vec![3; 32]);
    registration
        .secrets
        .insert("unexpected".into(), vec![7; 32]);
    assert!(registration.validate_secret_commitments().is_err());
}

#[test]
fn request_signature_covers_operation_attempt_context_and_ciphertext() {
    let policy = signed();
    let expected = request_context(&policy, Operation::Execute);
    let command = EscrowCommand::sign(
        expected.clone(),
        Payload::new(vec![1, 2, 3]).unwrap(),
        &[8; 32],
    )
    .unwrap();
    command.verify(&expected, key(8).as_bytes()).unwrap();
    let mut changed = command.clone();
    changed.encrypted_request = Payload::new(vec![1, 2, 4]).unwrap();
    assert!(changed.verify(&expected, key(8).as_bytes()).is_err());
    let mut changed = command.clone();
    changed.context.operation = Operation::Prepare;
    assert!(changed.verify(&changed.context, key(8).as_bytes()).is_err());
    let mut changed = command.clone();
    changed.context.attempt.as_mut().unwrap().signing_session_id = Some(SessionId::new_v7());
    assert!(changed.verify(&changed.context, key(8).as_bytes()).is_err());
    let mut wrong = expected.clone();
    wrong.escrow.user_id = UserId::new_v7();
    assert!(command.verify(&wrong, key(8).as_bytes()).is_err());
    let mut wrong = expected;
    wrong.schema_version = SCHEMA_VERSION + 1;
    assert!(EscrowCommand::sign(wrong, Payload::new(vec![1]).unwrap(), &[8; 32]).is_err());
}

#[test]
fn enclave_response_authenticates_issuer_epoch_phase_payload_and_receipt() {
    let policy = signed();
    let expected = ReceiptContext {
        schema_version: crate::escrow::SCHEMA_VERSION,
        enclave_id: crate::EnclaveId::new(1),
        enclave_key_epoch: 8,
        request: request_context(&policy, Operation::Prepare),
        request_digest: [9; 32],
    };
    let response = EscrowResponse::sign(
        expected.clone(),
        Payload::new(vec![1]).unwrap(),
        Payload::new(vec![2]).unwrap(),
        &[8; 32],
    )
    .unwrap();
    response.verify(&expected, key(8).as_bytes()).unwrap();
    let mut altered = response.clone();
    altered.output = Payload::new(vec![3]).unwrap();
    assert!(altered.verify(&expected, key(8).as_bytes()).is_err());
    let mut altered = response.clone();
    altered.sealed_state = Payload::new(vec![3]).unwrap();
    assert!(altered.verify(&expected, key(8).as_bytes()).is_err());
    let mut wrong_epoch = expected.clone();
    wrong_epoch.enclave_key_epoch += 1;
    assert!(response.verify(&wrong_epoch, key(8).as_bytes()).is_err());
    let mut wrong_issuer = expected.clone();
    wrong_issuer.enclave_id = crate::EnclaveId::new(2);
    assert!(response.verify(&wrong_issuer, key(8).as_bytes()).is_err());
    let mut wrong = expected.clone();
    wrong.request.operation = Operation::Execute;
    assert!(response.verify(&wrong, key(8).as_bytes()).is_err());
    assert!(response.verify(&expected, key(9).as_bytes()).is_err());
}

#[test]
fn bounded_versioned_wire_rejects_unknown_fields_and_context_substitution() {
    let policy = signed();
    let request = BindEscrowRequest {
        participant_policies: BTreeMap::new(),
        binding_data: Payload::default(),
        schema_version: crate::escrow::SCHEMA_VERSION,
        policy: policy.clone(),
        application_context: Payload::new(b"exact-document".to_vec()).unwrap(),
    };
    request
        .verify(&policy.policy.context, key(2).as_bytes())
        .unwrap();
    let mut changed = request.clone();
    changed.application_context = Payload::new(b"other-document".to_vec()).unwrap();
    assert!(changed
        .verify(&policy.policy.context, key(2).as_bytes())
        .is_err());
    assert!(Payload::new(vec![0; MAX_PAYLOAD_BYTES + 1]).is_err());
    assert!(decode::<EscrowPolicy>(&vec![b' '; MAX_WIRE_BYTES + 1]).is_err());
    let mut wire = serde_json::to_value(&policy.policy).unwrap();
    wire["host_verified"] = serde_json::json!(true);
    assert!(serde_json::from_value::<EscrowPolicy>(wire).is_err());
    let mut oversized = fixture();
    oversized.grants = (0..MAX_ACTIONS + 1)
        .map(|index| {
            (
                format!("action{index}"),
                oversized.grants["release"].clone(),
            )
        })
        .collect();
    assert!(oversized.validate().is_err());
}

#[test]
fn opaque_payloads_use_bounded_canonical_base64_and_preserve_binary_transport() {
    let value = Payload::new(vec![0, 1, 254, 255]).unwrap();
    let json = serde_json::to_string(&value).unwrap();
    assert_eq!(json, "\"AAH+/w==\"");
    assert_eq!(serde_json::from_str::<Payload>(&json).unwrap(), value);
    let binary = bincode::serialize(&value).unwrap();
    assert_eq!(
        binary,
        bincode::serialize(&vec![0_u8, 1, 254, 255]).unwrap()
    );
    assert_eq!(bincode::deserialize::<Payload>(&binary).unwrap(), value);
    for invalid in ["\"AAH+/x==\"", "\"AAH+/w\"", "\"%\"", "[0,1,254,255]"] {
        assert!(
            serde_json::from_str::<Payload>(invalid).is_err(),
            "{invalid}"
        );
    }
    let maximum = Payload::new(vec![255; MAX_PAYLOAD_BYTES]).unwrap();
    let encoded = serde_json::to_string(&maximum).unwrap();
    assert_eq!(encoded.len(), MAX_PAYLOAD_BYTES.div_ceil(3) * 4 + 2);
    assert_eq!(serde_json::from_str::<Payload>(&encoded).unwrap(), maximum);
    let too_large = format!("\"{}\"", "AAAA".repeat(MAX_PAYLOAD_BYTES.div_ceil(3) + 1));
    assert!(serde_json::from_str::<Payload>(&too_large).is_err());
    let too_large = bincode::serialize(&vec![0_u8; MAX_PAYLOAD_BYTES + 1]).unwrap();
    assert!(bincode::deserialize::<Payload>(&too_large).is_err());
}

#[test]
fn generic_commands_and_responses_roundtrip_over_actual_bincode_transport() {
    use crate::protocol::{
        EnclaveCommand, EnclaveOutcome, KeygenCommand, KeygenOutcome, MusigCommand, MusigOutcome,
    };
    let policy = signed();
    let context = request_context(&policy, Operation::Execute);
    let command = EscrowCommand::sign(
        context.clone(),
        Payload::new(vec![1, 2, 3]).unwrap(),
        &[8; 32],
    )
    .unwrap();
    let digest = command.digest().unwrap();
    let transport = EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(command)));
    let bytes = bincode::serialize(&transport).unwrap();
    let decoded: EnclaveCommand = bincode::deserialize(&bytes).unwrap();
    let EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(command))) = decoded
    else {
        panic!("wrong decoded command")
    };
    command.verify(&context, key(8).as_bytes()).unwrap();
    assert_eq!(command.digest().unwrap(), digest);
    let receipt = ReceiptContext {
        schema_version: crate::escrow::SCHEMA_VERSION,
        enclave_id: crate::EnclaveId::new(1),
        enclave_key_epoch: 3,
        request: context,
        request_digest: digest,
    };
    let response = EscrowResponse::sign(
        receipt.clone(),
        Payload::new(vec![4]).unwrap(),
        Payload::new(vec![5]).unwrap(),
        &[9; 32],
    )
    .unwrap();
    let transport = EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::Escrow(Box::new(
        response,
    ))));
    let bytes = bincode::serialize(&transport).unwrap();
    let decoded: EnclaveOutcome = bincode::deserialize(&bytes).unwrap();
    let EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::Escrow(response))) = decoded
    else {
        panic!("wrong decoded response")
    };
    response.verify(&receipt, key(9).as_bytes()).unwrap();
}

#[test]
fn subset_tweak_must_match_keygen_context_while_full_group_can_override() {
    let mut policy = fixture();
    let Action::Sign { scope } = policy
        .grants
        .get_mut("sign")
        .unwrap()
        .operation
        .exact_mut()
        .unwrap()
    else {
        panic!("expected signing grant")
    };
    scope.session_tweak = KeyTweak::TaprootKeyPath;
    // Full-group signing rebuilds the aggregate with the item's exact tweak.
    scope
        .validate(&policy.context, &policy.participant_public_key)
        .unwrap();
    scope.batch[0].subset_id = Some(Uuid::now_v7());
    assert!(scope
        .validate(&policy.context, &policy.participant_public_key)
        .is_err());
    scope.batch[0].tweak = KeyTweak::TaprootKeyPath;
    scope
        .validate(&policy.context, &policy.participant_public_key)
        .unwrap();
    scope.batch[0].tweak = KeyTweak::TaprootMerkleRoot {
        merkle_root: [7; 32],
    };
    assert!(scope
        .validate(&policy.context, &policy.participant_public_key)
        .is_err());
}

#[test]
fn late_bound_permissions_require_a_verifier_and_cannot_escalate() {
    let mut policy = fixture();
    let sign_action = policy.grants["sign"].operation.exact().unwrap().clone();
    policy.grants.get_mut("sign").unwrap().operation = Permission::Sign;
    assert!(policy.validate().is_err());
    policy.grants.get_mut("sign").unwrap().condition = Condition::VerifierRule {
        rule: "document_approved".into(),
    };
    assert!(policy.validate().is_err());
    policy.verifier = Some(VerifierPolicy {
        id: "document-approval".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    policy.validate().unwrap();
    let grant = &policy.grants["sign"];
    grant
        .operation
        .validate_action(&sign_action, &policy)
        .unwrap();
    let release = policy.grants["release"].operation.exact().unwrap();
    assert!(grant.operation.validate_action(release, &policy).is_err());
    let signed = SignedEscrowPolicy::sign(policy.clone(), &[2; 32]).unwrap();
    assert!(signed
        .authorize(
            &policy.context,
            key(2).as_bytes(),
            "sign",
            &attempt(true),
            &sign_action,
            &ConditionProof::None
        )
        .is_err());
    assert!(signed
        .authorize(
            &policy.context,
            key(2).as_bytes(),
            "sign",
            &attempt(true),
            &sign_action,
            &ConditionProof::VerifierEvidence {
                evidence: Payload::encode(&true).unwrap()
            }
        )
        .is_err());
    let Action::ReleaseSecret { name, recipient } = release else {
        panic!()
    };
    let permission = Permission::ReleaseSecret {
        name: name.clone(),
        recipient: recipient.clone(),
    };
    permission.validate_action(release, &policy).unwrap();
    assert!(permission
        .validate_action(
            &Action::ReleaseSecret {
                name: name.clone(),
                recipient: Recipient {
                    encryption_public_key: key(9)
                }
            },
            &policy
        )
        .is_err());
    assert!(permission
        .validate_action(
            &Action::ReleaseSigningKey {
                public_key: key(2),
                recipient: recipient.clone()
            },
            &policy
        )
        .is_err());
    let mut changed = signed;
    changed.policy.verifier.as_mut().unwrap().policy_data =
        Payload::new(b"replacement rules".to_vec()).unwrap();
    assert!(changed.verify(&policy.context, key(2).as_bytes()).is_err());
}

#[test]
fn repetition_requires_an_explicit_signing_grant_and_is_participant_signed() {
    let mut policy = fixture();
    for id in ["sign", "release"] {
        policy.grants.get_mut(id).unwrap().repetition = Repetition::RepeatIdenticalSigningScope;
        assert!(policy.validate().is_err());
        policy.grants.get_mut(id).unwrap().repetition = Repetition::Once;
    }
    policy.verifier = Some(VerifierPolicy {
        id: "document-approval".into(),
        version: 1,
        policy_data: protocol::Payload::default(),
    });
    let grant = policy.grants.get_mut("sign").unwrap();
    grant.operation = Permission::Sign;
    grant.condition = Condition::VerifierRule {
        rule: "document_approved".into(),
    };
    grant.repetition = Repetition::RepeatIdenticalSigningScope;
    let signed = SignedEscrowPolicy::sign(policy, &[2; 32]).unwrap();
    signed
        .verify(&signed.policy.context, key(2).as_bytes())
        .unwrap();
    let mut changed = signed.clone();
    changed.policy.grants.get_mut("sign").unwrap().repetition = Repetition::Once;
    assert!(changed
        .verify(&signed.policy.context, key(2).as_bytes())
        .is_err());
    let mut invalid = signed.policy;
    let grant = invalid.grants.get_mut("release").unwrap();
    let Action::ReleaseSecret { name, recipient } = grant.operation.exact().unwrap().clone() else {
        panic!()
    };
    grant.operation = Permission::ReleaseSecret { name, recipient };
    grant.condition = Condition::VerifierRule {
        rule: "document_approved".into(),
    };
    grant.repetition = Repetition::RepeatIdenticalSigningScope;
    assert!(invalid.validate().is_err());
}

#[test]
fn renewable_preparation_is_signed_separate_from_execution_and_restricted_to_fixed_releases() {
    let mut policy = fixture();
    policy.grants.get_mut("sign").unwrap().preparation =
        PreparationPolicy::RenewableIdenticalAction;
    assert!(policy.validate().is_err());
    policy.grants.get_mut("sign").unwrap().preparation = PreparationPolicy::Single;
    policy.grants.get_mut("release").unwrap().preparation =
        PreparationPolicy::RenewableIdenticalAction;
    assert_eq!(policy.grants["release"].repetition, Repetition::Once);
    let signed = SignedEscrowPolicy::sign(policy, &[2; 32]).unwrap();
    signed
        .verify(&signed.policy.context, key(2).as_bytes())
        .unwrap();
    let mut changed = signed.clone();
    changed
        .policy
        .grants
        .get_mut("release")
        .unwrap()
        .preparation = PreparationPolicy::Single;
    assert!(changed
        .verify(&signed.policy.context, key(2).as_bytes())
        .is_err());
}

fn bip340_grant(repetition: crate::escrow::Repetition) -> ActionGrant {
    ActionGrant {
        preparation: crate::escrow::PreparationPolicy::Single,
        repetition,
        unbound: false,
        condition: Condition::VerifierRule {
            rule: "spend_approved".into(),
        },
        operation: Permission::SignBip340,
    }
}
fn bip340_scope(public_key: PublicKeyBytes, items: usize) -> Bip340Scope {
    Bip340Scope {
        public_key,
        items: (0..items)
            .map(|index| Bip340Item {
                item_id: Uuid::now_v7(),
                digest: sha256(&[index as u8]),
            })
            .collect(),
    }
}

#[test]
fn only_an_unbound_permission_prepares_without_a_binding_receipt() {
    use crate::escrow::protocol::PrepareEscrowRequest;

    let mut policy = fixture();
    policy.verifier = Some(VerifierPolicy {
        id: "spend-approval".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    policy.grants.insert(
        "spend".into(),
        bip340_grant(crate::escrow::Repetition::VerifierAuthorizedAttempts),
    );
    policy.grants.insert(
        "refund".into(),
        ActionGrant {
            unbound: true,
            ..bip340_grant(crate::escrow::Repetition::VerifierAuthorizedAttempts)
        },
    );
    policy.validate().unwrap();

    let request = |action_id: &str, binding_receipt: Payload| PrepareEscrowRequest {
        schema_version: crate::escrow::SCHEMA_VERSION,
        binding_receipt,
        action_id: action_id.into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: None,
        },
        action: None,
        action_parameters: Payload::encode(&"parameters").unwrap(),
        prior_preparation_receipts: vec![],
    };
    let receipt = Payload::encode(&"a sealed binding").unwrap();

    // A bound permission acts under the binding it is given.
    request("spend", receipt.clone()).validate(&policy).unwrap();
    assert!(request("spend", Payload::default())
        .validate(&policy)
        .is_err());

    // An unbound one acts under a binding the enclave derives, so it is given none.
    request("refund", Payload::default())
        .validate(&policy)
        .unwrap();
    assert!(request("refund", receipt).validate(&policy).is_err());
}

#[test]
fn bip340_permission_is_verifier_authorized_and_signs_only_with_the_participant_key() {
    let mut policy = fixture();
    policy.verifier = Some(VerifierPolicy {
        id: "spend-approval".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    policy.grants.insert(
        "spend".into(),
        bip340_grant(crate::escrow::Repetition::VerifierAuthorizedAttempts),
    );
    policy.validate().unwrap();

    let grant = &policy.grants["spend"];
    let action = Action::SignBip340 {
        scope: bip340_scope(key(2), 3),
    };
    grant.operation.validate_action(&action, &policy).unwrap();
    // A two-place pool of 20 players needs 1,182 items; the cap leaves room for a retry.
    let full = Action::SignBip340 {
        scope: bip340_scope(key(2), MAX_BATCH_ITEMS),
    };
    grant.operation.validate_action(&full, &policy).unwrap();
    // It is not a MuSig2 permit, a release, or another participant's key.
    let musig = policy.grants["sign"].operation.exact().unwrap();
    assert!(grant.operation.validate_action(musig, &policy).is_err());
    let release = policy.grants["release"].operation.exact().unwrap();
    assert!(grant.operation.validate_action(release, &policy).is_err());
    for scope in [
        bip340_scope(key(9), 1),
        bip340_scope(key(2), 0),
        bip340_scope(key(2), MAX_BATCH_ITEMS + 1),
    ] {
        assert!(grant
            .operation
            .validate_action(&Action::SignBip340 { scope }, &policy)
            .is_err());
    }
    let mut duplicate = bip340_scope(key(2), 2);
    duplicate.items[1].item_id = duplicate.items[0].item_id;
    assert!(policy
        .validate_action(&Action::SignBip340 { scope: duplicate })
        .is_err());

    // A BIP340 attempt has no MuSig2 signing session.
    assert!(attempt(false).validate(&action, &policy.context).is_ok());
    assert!(attempt(true).validate(&action, &policy.context).is_err());

    // Without a verifier rule, only an exact scope can be granted.
    policy.grants.get_mut("spend").unwrap().condition = Condition::Unconditional;
    assert!(policy.validate().is_err());
}

#[test]
fn per_attempt_repetition_is_only_for_verifier_authorized_signing() {
    let mut policy = fixture();
    policy.verifier = Some(VerifierPolicy {
        id: "spend-approval".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    policy.grants.insert(
        "spend".into(),
        bip340_grant(crate::escrow::Repetition::VerifierAuthorizedAttempts),
    );
    policy.validate().unwrap();

    // Verifier-authorized MuSig2 signing may also repeat per attempt, each in its own session.
    let exact_sign = policy.grants["sign"].clone();
    let sign = policy.grants.get_mut("sign").unwrap();
    sign.repetition = crate::escrow::Repetition::VerifierAuthorizedAttempts;
    sign.condition = Condition::VerifierRule {
        rule: "document_approved".into(),
    };
    sign.operation = Permission::Sign;
    policy.validate().unwrap();
    // An exact MuSig2 scope cannot: there is nothing left to verify.
    let mut exact = exact_sign;
    exact.repetition = crate::escrow::Repetition::VerifierAuthorizedAttempts;
    policy.grants.insert("exact_sign".into(), exact);
    assert!(policy.validate().is_err());
    policy.grants.remove("exact_sign");

    // Releases never repeat per attempt.
    policy.grants.get_mut("release").unwrap().repetition =
        crate::escrow::Repetition::VerifierAuthorizedAttempts;
    assert!(policy.validate().is_err());
    policy.grants.get_mut("release").unwrap().repetition = crate::escrow::Repetition::Once;

    // An exact BIP340 scope cannot repeat per attempt either: there is nothing left to verify.
    policy.grants.insert(
        "exact".into(),
        ActionGrant {
            preparation: crate::escrow::PreparationPolicy::Single,
            repetition: crate::escrow::Repetition::VerifierAuthorizedAttempts,
            unbound: false,
            condition: Condition::HashlockSha256 {
                commitment: sha256(&[4; 32]),
            },
            operation: Permission::Exact {
                action: Action::SignBip340 {
                    scope: bip340_scope(key(2), 1),
                },
            },
        },
    );
    assert!(policy.validate().is_err());
}

#[test]
fn a_deposit_scoped_command_names_its_keygen_session_under_its_signature() {
    use crate::protocol::{EnclaveCommand, KeygenCommand, MusigCommand};
    let policy = signed();
    let plain = request_context(&policy, Operation::Execute);
    assert_eq!(plain.session_id(), &policy.policy.context.keygen_session_id);
    // Without a keygen session the context encodes as before the field existed.
    let json = serde_json::to_value(&plain).unwrap();
    assert!(json.get("keygen_session_id").is_none());
    assert_eq!(
        serde_json::from_value::<RequestContext>(json).unwrap(),
        plain
    );

    // A deposit-scoped policy names its scope, so the command names the session it acts in.
    let session = SessionId::new_v7();
    let mut scoped = plain.clone();
    scoped.keygen_session_id = Some(session.clone());
    scoped.validate().unwrap();
    assert_eq!(scoped.session_id(), &session);
    let json = serde_json::to_value(&scoped).unwrap();
    assert_eq!(json["keygen_session_id"], session.to_string());
    assert_eq!(
        serde_json::from_value::<RequestContext>(json).unwrap(),
        scoped
    );
    // Only when it differs from the policy's own context, and is not nil.
    for id in [
        policy.policy.context.keygen_session_id.clone(),
        SessionId::from(Uuid::nil()),
    ] {
        let mut named = plain.clone();
        named.keygen_session_id = Some(id);
        assert!(named.validate().is_err());
    }

    // The authority's signature covers the session, and the enclave routes by it.
    let command =
        EscrowCommand::sign(scoped.clone(), Payload::new(vec![1]).unwrap(), &[8; 32]).unwrap();
    command.verify(&scoped, key(8).as_bytes()).unwrap();
    let mut moved = command.clone();
    moved.context.keygen_session_id = Some(SessionId::new_v7());
    assert!(moved.verify(&moved.context, key(8).as_bytes()).is_err());
    assert_ne!(moved.digest().unwrap(), command.digest().unwrap());
    let transport = EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(command)));
    assert_eq!(transport.session_id().unwrap(), session);
    let decoded: EnclaveCommand =
        bincode::deserialize(&bincode::serialize(&transport).unwrap()).unwrap();
    let EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(decoded))) = decoded
    else {
        panic!("wrong decoded command")
    };
    decoded.verify(&scoped, key(8).as_bytes()).unwrap();
    let plain_command =
        EscrowCommand::sign(plain.clone(), Payload::new(vec![1]).unwrap(), &[8; 32]).unwrap();
    let transport =
        EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(plain_command)));
    assert_eq!(
        transport.session_id().unwrap(),
        policy.policy.context.keygen_session_id
    );
}

/// The request context as it was before a command could name its keygen session.
#[derive(Serialize)]
struct LegacyRequestContext<'a> {
    schema_version: u16,
    operation: Operation,
    escrow: &'a EscrowContext,
    policy_digest: [u8; 32],
    request_id: Uuid,
    action_id: &'a Option<String>,
    attempt: &'a Option<ActionAttempt>,
}

fn legacy_context(context: &RequestContext) -> LegacyRequestContext<'_> {
    LegacyRequestContext {
        schema_version: context.schema_version,
        operation: context.operation,
        escrow: &context.escrow,
        policy_digest: context.policy_digest,
        request_id: context.request_id,
        action_id: &context.action_id,
        attempt: &context.attempt,
    }
}

/// The receipt context as an enclave signed it before a command could name its keygen session.
#[derive(Serialize)]
struct LegacyReceiptContext<'a> {
    schema_version: u16,
    enclave_id: crate::EnclaveId,
    enclave_key_epoch: u64,
    request: &'a LegacyRequestContext<'a>,
    request_digest: [u8; 32],
}

#[test]
fn a_command_and_receipt_written_before_session_naming_still_decode_and_verify() {
    let policy = signed();
    let context = request_context(&policy, Operation::Execute);
    let legacy = legacy_context(&context);
    let encrypted = Payload::new(vec![1, 2, 3]).unwrap();
    // A command signed and stored, for example in a client journal, before the field existed.
    let written_before = serde_json::to_vec(&serde_json::json!({
        "context": legacy,
        "encrypted_request": encrypted,
        "authorization": sign_authorization(&[8; 32], "escrow-request-v1", &(&legacy, &encrypted))
            .unwrap(),
    }))
    .unwrap();
    let stored: EscrowCommand = serde_json::from_slice(&written_before).unwrap();
    assert_eq!(stored.context, context);
    stored.verify(&context, key(8).as_bytes()).unwrap();
    assert_eq!(
        stored.digest().unwrap(),
        authorization_digest("escrow-command-v1", &(&legacy, &encrypted)).unwrap()
    );
    assert_eq!(
        serde_json::to_vec(&context).unwrap(),
        serde_json::to_vec(&legacy).unwrap()
    );
    // So does the receipt an enclave signed for it before the field existed.
    let request_digest = stored.digest().unwrap();
    let legacy_receipt = LegacyReceiptContext {
        schema_version: crate::escrow::SCHEMA_VERSION,
        enclave_id: crate::EnclaveId::new(1),
        enclave_key_epoch: 3,
        request: &legacy,
        request_digest,
    };
    let output = Payload::new(vec![4]).unwrap();
    let sealed_state = Payload::new(vec![5]).unwrap();
    let written_before = serde_json::to_vec(&serde_json::json!({
        "context": legacy_receipt,
        "output": output,
        "sealed_state": sealed_state,
        "enclave_signature": sign_authorization(
            &[9; 32],
            "escrow-response-v1",
            &(&legacy_receipt, &output, &sealed_state),
        )
        .unwrap(),
    }))
    .unwrap();
    let receipt = ReceiptContext {
        schema_version: crate::escrow::SCHEMA_VERSION,
        enclave_id: crate::EnclaveId::new(1),
        enclave_key_epoch: 3,
        request: context.clone(),
        request_digest,
    };
    let stored: EscrowResponse = serde_json::from_slice(&written_before).unwrap();
    assert_eq!(stored.context, receipt);
    stored.verify(&receipt, key(9).as_bytes()).unwrap();
    assert_eq!(
        serde_json::to_vec(&receipt).unwrap(),
        serde_json::to_vec(&legacy_receipt).unwrap()
    );
}

/// Binary encodings cannot omit a field, so the bincode channel between gateway and enclave,
/// which upgrade together, carries the session after the earlier layout. Stored state is JSON.
#[test]
fn the_binary_enclave_channel_appends_the_session_to_the_earlier_layout() {
    let policy = signed();
    let context = request_context(&policy, Operation::Bind);
    let earlier = bincode::serialize(&legacy_context(&context)).unwrap();
    assert_eq!(
        bincode::serialize(&context).unwrap(),
        [earlier.as_slice(), &[0_u8]].concat()
    );
    assert!(bincode::deserialize::<RequestContext>(&earlier).is_err());
    let mut scoped = context;
    scoped.keygen_session_id = Some(SessionId::new_v7());
    assert_eq!(
        bincode::deserialize::<RequestContext>(&bincode::serialize(&scoped).unwrap()).unwrap(),
        scoped
    );
}

#[test]
fn escrow_constants_bounds_validation_and_protocol_invariants() {
    // Explicit constant bounds assertions.
    assert_eq!(MAX_PAYLOAD_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_WIRE_BYTES, 2 * MAX_PAYLOAD_BYTES);
    assert_eq!(MAX_POLICY_BYTES, 256 * 1024);
    assert_eq!(MAX_PREPARATION_CACHE_BYTES, 128 * 1024 * 1024);
    assert_eq!(MAX_PREPARATION_REQUESTS_PER_PARTICIPANT, MAX_ACTIONS * 4);
    assert_eq!(
        PREPARATION_RESPONSE_RESERVATION_BYTES,
        MAX_PAYLOAD_BYTES * 2 + 8192
    );

    // Identifier name() bounds: empty, 64 valid, 65 invalid, bad char invalid.
    assert!(name("").is_err());
    assert!(name(&"a".repeat(64)).is_ok());
    assert!(name(&"a".repeat(65)).is_err());
    assert!(name("bad space").is_err());

    // decode() exact MAX_WIRE_BYTES vs MAX_WIRE_BYTES + 2.
    let mut exact_wire = vec![b' '; MAX_WIRE_BYTES - 2];
    exact_wire.extend_from_slice(b"{}");
    assert!(decode::<serde_json::Value>(&exact_wire).is_ok());
    let mut over_wire = vec![b' '; MAX_WIRE_BYTES];
    over_wire.extend_from_slice(b"{}");
    assert!(decode::<serde_json::Value>(&over_wire).is_err());

    // EscrowContext::validate checks each nil field independently.
    let base = fixture();
    let mut ctx = base.context.clone();
    ctx.escrow_id = Uuid::nil();
    assert!(ctx.validate().is_err());
    let mut ctx = base.context.clone();
    ctx.keygen_session_id = SessionId::from(Uuid::nil());
    assert!(ctx.validate().is_err());
    let mut ctx = base.context.clone();
    ctx.user_id = UserId::from(Uuid::nil());
    assert!(ctx.validate().is_err());

    // Condition::Unconditional accepts ConditionProof::None.
    Condition::Unconditional
        .verify(&ConditionProof::None)
        .unwrap();
    assert!(Condition::Unconditional
        .verify(&ConditionProof::HashlockPreimage {
            preimage: vec![1; 32],
        })
        .is_err());

    // SigningScope::validate: empty, exact MAX_BATCH_ITEMS, MAX_BATCH_ITEMS + 1,
    // nil subset_id, empty signers, exact MAX_SIGNERS, MAX_SIGNERS + 1, nil/dup signer user_id.
    let make_item = |signers: Vec<ScopeSigner>| SigningItem {
        item_id: Uuid::now_v7(),
        message_digest: sha256(b"msg"),
        subset_id: None,
        signers,
        tweak: KeyTweak::None,
        adaptor: AdaptorContext::None,
    };
    let participant_signer = ScopeSigner {
        user_id: base.context.user_id.clone(),
        public_key: key(2),
    };
    let empty_batch = SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![],
    };
    assert!(empty_batch
        .validate(&base.context, &base.participant_public_key)
        .is_err());

    let max_batch = SigningScope {
        session_tweak: KeyTweak::None,
        batch: (0..MAX_BATCH_ITEMS)
            .map(|_| make_item(vec![participant_signer.clone()]))
            .collect(),
    };
    max_batch
        .validate(&base.context, &base.participant_public_key)
        .unwrap();
    let mut over_batch = max_batch;
    over_batch
        .batch
        .push(make_item(vec![participant_signer.clone()]));
    assert!(over_batch
        .validate(&base.context, &base.participant_public_key)
        .is_err());

    let mut nil_subset_item = make_item(vec![participant_signer.clone()]);
    nil_subset_item.subset_id = Some(Uuid::nil());
    assert!(SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![nil_subset_item],
    }
    .validate(&base.context, &base.participant_public_key)
    .is_err());

    let empty_signers_err = SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![make_item(vec![])],
    }
    .validate(&base.context, &base.participant_public_key)
    .unwrap_err();
    assert!(empty_signers_err
        .to_string()
        .contains("Invalid escrow signing item or subset"));

    // Generate MAX_SIGNERS + 1 distinct canonical keys (including participant key(2)).
    let secp = Secp256k1::new();
    let mut extra_signers: Vec<ScopeSigner> = (0..MAX_SIGNERS)
        .map(|i| {
            let mut secret = [0u8; 32];
            secret[28..32].copy_from_slice(&((i as u32) + 100).to_be_bytes());
            let pk =
                PublicKey::from_secret_key(&secp, &SecretKey::from_byte_array(secret).unwrap());
            ScopeSigner {
                user_id: UserId::new_v7(),
                public_key: PublicKeyBytes::new(&pk.serialize()).unwrap(),
            }
        })
        .collect();
    let mut exact_signers = extra_signers[..MAX_SIGNERS - 1].to_vec();
    exact_signers.push(participant_signer.clone());
    exact_signers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![make_item(exact_signers)],
    }
    .validate(&base.context, &base.participant_public_key)
    .unwrap();

    extra_signers.push(participant_signer.clone());
    extra_signers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    assert!(SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![make_item(extra_signers)],
    }
    .validate(&base.context, &base.participant_public_key)
    .is_err());

    let mut nil_user_signers = vec![
        participant_signer.clone(),
        ScopeSigner {
            user_id: UserId::from(Uuid::nil()),
            public_key: key(9),
        },
    ];
    nil_user_signers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    assert!(SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![make_item(nil_user_signers)],
    }
    .validate(&base.context, &base.participant_public_key)
    .is_err());

    let dup_user = UserId::new_v7();
    let mut dup_user_signers = vec![
        participant_signer,
        ScopeSigner {
            user_id: dup_user.clone(),
            public_key: key(9),
        },
        ScopeSigner {
            user_id: dup_user,
            public_key: key(10),
        },
    ];
    dup_user_signers.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    assert!(SigningScope {
        session_tweak: KeyTweak::None,
        batch: vec![make_item(dup_user_signers)],
    }
    .validate(&base.context, &base.participant_public_key)
    .is_err());

    // Permission::ReleaseSigningKey rejects mismatched recipient when public_key matches.
    let key_perm = Permission::ReleaseSigningKey {
        public_key: key(2),
        recipient: Recipient {
            encryption_public_key: key(5),
        },
    };
    key_perm
        .validate_action(
            &Action::ReleaseSigningKey {
                public_key: key(2),
                recipient: Recipient {
                    encryption_public_key: key(5),
                },
            },
            &base,
        )
        .unwrap();
    assert!(key_perm
        .validate_action(
            &Action::ReleaseSigningKey {
                public_key: key(2),
                recipient: Recipient {
                    encryption_public_key: key(9),
                },
            },
            &base,
        )
        .is_err());
}

#[test]
fn escrow_policy_limits_deposits_verified_action_and_protocol_validation() {
    // EscrowPolicy::validate secret count, grant count, verifier/unbound rules, and MAX_POLICY_BYTES.
    let mut policy = fixture();
    policy.secrets.clear();
    for i in 0..MAX_SECRETS {
        policy.secrets.insert(
            if i == 0 {
                "document-key".to_string()
            } else {
                format!("sec-{i}")
            },
            SecretCommitment::from_secret(&[3; 32]).unwrap(),
        );
    }
    policy.validate().unwrap();
    policy.secrets.insert(
        "sec-extra".to_string(),
        SecretCommitment::from_secret(&[3; 32]).unwrap(),
    );
    assert!(policy.validate().is_err());

    let mut policy = fixture();
    policy.grants.clear();
    assert!(policy.validate().is_err());

    let mut policy = fixture();
    let sample_grant = policy.grants["release"].clone();
    while policy.grants.len() < MAX_ACTIONS {
        let idx = policy.grants.len();
        policy
            .grants
            .insert(format!("g-{idx}"), sample_grant.clone());
    }
    policy.validate().unwrap();
    policy.grants.insert("g-extra".to_string(), sample_grant);
    assert!(policy.validate().is_err());

    // Repetition::VerifierAuthorizedAttempts requires BOTH signing op and VerifierRule.
    let mut p1 = fixture();
    p1.verifier = Some(VerifierPolicy {
        id: "v".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    p1.grants.insert(
        "bad-rep-cond".into(),
        ActionGrant {
            preparation: PreparationPolicy::Single,
            repetition: Repetition::VerifierAuthorizedAttempts,
            unbound: false,
            condition: Condition::Unconditional,
            operation: Permission::SignBip340,
        },
    );
    assert!(p1
        .validate()
        .unwrap_err()
        .to_string()
        .contains("Per-attempt repetition"));

    let mut p2 = fixture();
    p2.verifier = Some(VerifierPolicy {
        id: "v".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    p2.grants.insert(
        "bad-rep-op".into(),
        ActionGrant {
            preparation: PreparationPolicy::Single,
            repetition: Repetition::VerifierAuthorizedAttempts,
            unbound: false,
            condition: Condition::VerifierRule { rule: "r".into() },
            operation: Permission::ReleaseSecret {
                name: "document-key".into(),
                recipient: Recipient {
                    encryption_public_key: key(5),
                },
            },
        },
    );
    assert!(p2
        .validate()
        .unwrap_err()
        .to_string()
        .contains("Per-attempt repetition"));

    // grant.unbound requires BOTH SignBip340 and VerifierRule.
    let mut p3 = fixture();
    p3.verifier = Some(VerifierPolicy {
        id: "v".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    p3.grants.insert(
        "bad-unbound-cond".into(),
        ActionGrant {
            preparation: PreparationPolicy::Single,
            repetition: Repetition::Once,
            unbound: true,
            condition: Condition::Unconditional,
            operation: Permission::SignBip340,
        },
    );
    assert!(p3
        .validate()
        .unwrap_err()
        .to_string()
        .contains("An unbound permission requires verifier-authorized BIP340 signing"));

    let mut p4 = fixture();
    p4.verifier = Some(VerifierPolicy {
        id: "v".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    p4.grants.insert(
        "bad-unbound-op".into(),
        ActionGrant {
            preparation: PreparationPolicy::Single,
            repetition: Repetition::Once,
            unbound: true,
            condition: Condition::VerifierRule { rule: "r".into() },
            operation: Permission::Sign,
        },
    );
    assert!(p4
        .validate()
        .unwrap_err()
        .to_string()
        .contains("An unbound permission requires verifier-authorized BIP340 signing"));

    // Exact MAX_POLICY_BYTES succeeds; MAX_POLICY_BYTES + 1 fails.
    let mut sized = fixture();
    sized.context.application.namespace = "a".to_string();
    sized.verifier = Some(VerifierPolicy {
        id: "v".into(),
        version: 1,
        policy_data: Payload::new(vec![0u8; 190_000]).unwrap(),
    });
    let base_len = serde_json::to_vec(&sized).unwrap().len();
    let needed = MAX_POLICY_BYTES - base_len;
    let extra_raw = (needed / 4) * 3;
    let rem = needed % 4;
    sized.verifier.as_mut().unwrap().policy_data =
        Payload::new(vec![0u8; 190_000 + extra_raw]).unwrap();
    sized.context.application.namespace = "a".repeat(1 + rem);
    let exact_len = serde_json::to_vec(&sized).unwrap().len();
    assert_eq!(exact_len, MAX_POLICY_BYTES);
    sized.validate().unwrap();

    sized.context.application.namespace.push('a');
    assert_eq!(
        serde_json::to_vec(&sized).unwrap().len(),
        MAX_POLICY_BYTES + 1
    );
    assert!(sized.validate().is_err());

    // EscrowPolicy::digest and verify_deposits.
    let mut dep_policy = fixture();
    dep_policy.secrets.insert(
        "second-key".into(),
        SecretCommitment::from_secret(&[7; 32]).unwrap(),
    );
    let d1 = dep_policy.digest().unwrap();
    assert_eq!(
        d1,
        authorization_digest("escrow-policy-v2", &dep_policy).unwrap()
    );
    assert_ne!(d1, [0; 32]);
    assert_ne!(d1, [1; 32]);
    assert_ne!(d1, fixture().digest().unwrap());

    let dep_a = SecretDeposit {
        name: "document-key".into(),
        bytes: vec![3; 32],
    };
    let dep_b = SecretDeposit {
        name: "second-key".into(),
        bytes: vec![7; 32],
    };
    dep_policy.verify_deposits(&[dep_a, dep_b]).unwrap();
    assert!(dep_policy.verify_deposits(&[]).is_err());
    let dup_err = dep_policy
        .verify_deposits(&[
            SecretDeposit {
                name: "document-key".into(),
                bytes: vec![3; 32],
            },
            SecretDeposit {
                name: "document-key".into(),
                bytes: vec![3; 32],
            },
        ])
        .unwrap_err();
    assert!(dup_err.to_string().contains("Duplicate escrow deposit"));

    // VerifiedAction accessors and ExecutionLedger::check digest mismatch with same attempt.
    let signed_pol = signed();
    let sign_act = signed_pol.policy.grants["sign"]
        .operation
        .exact()
        .unwrap()
        .clone();
    let att = attempt(true);
    let verified = signed_pol
        .authorize(
            &signed_pol.policy.context,
            key(2).as_bytes(),
            "sign",
            &att,
            &sign_act,
            &proof(),
        )
        .unwrap();
    assert_eq!(
        verified.policy_digest(),
        signed_pol.policy.digest().unwrap()
    );
    assert_eq!(verified.action_id(), "sign");
    assert_eq!(verified.attempt_id(), att.attempt_id);
    assert_ne!(verified.execution_digest(), [0; 32]);
    assert_ne!(verified.execution_digest(), [1; 32]);

    let mut ledger = ExecutionLedger::default();
    assert_eq!(
        ledger.record_success(&verified).unwrap(),
        ExecutionStatus::Fresh
    );
    assert_eq!(ledger.check(&verified).unwrap(), ExecutionStatus::Replay);
    let tampered_digest = VerifiedAction {
        action: verified.action,
        policy_digest: verified.policy_digest,
        action_id: verified.action_id.clone(),
        attempt: verified.attempt.clone(),
        execution_digest: [0xee; 32],
    };
    assert!(ledger.check(&tampered_digest).is_err());

    // ActionAttempt::validate rejects keygen_session_id or nil signing_session_id.
    let same_session = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(signed_pol.policy.context.keygen_session_id.clone()),
    };
    assert!(same_session
        .validate(&sign_act, &signed_pol.policy.context)
        .is_err());
    let nil_session = ActionAttempt {
        attempt_id: Uuid::now_v7(),
        signing_session_id: Some(SessionId::from(Uuid::nil())),
    };
    assert!(nil_session
        .validate(&sign_act, &signed_pol.policy.context)
        .is_err());

    // EscrowRegistration::verify fails when policy or secrets do not match.
    let bad_reg = EscrowRegistration {
        policy: signed_pol.clone(),
        secrets: BTreeMap::new(),
    };
    assert!(bad_reg
        .verify(&signed_pol.policy.context, key(2).as_bytes())
        .is_err());

    // Protocol types: From<Payload> for Vec<u8>, RequestContext CBOR & nil attempt_id,
    // PrepareEscrowRequest MAX_ACTIONS & VerifierRule with Some(action),
    // ExecuteEscrowRequest::validate, ReceiptContext::validate.
    let raw_payload: Vec<u8> = Payload::new(vec![11, 22, 33]).unwrap().into();
    assert_eq!(raw_payload, vec![11, 22, 33]);

    let mut req_ctx = request_context(&signed_pol, Operation::Prepare);
    let cbor_none = serde_cbor::to_vec(&req_ctx).unwrap();
    let dec_none: RequestContext = serde_cbor::from_slice(&cbor_none).unwrap();
    assert_eq!(dec_none, req_ctx);
    req_ctx.keygen_session_id = Some(SessionId::new_v7());
    let cbor_some = serde_cbor::to_vec(&req_ctx).unwrap();
    let dec_some: RequestContext = serde_cbor::from_slice(&cbor_some).unwrap();
    assert_eq!(dec_some, req_ctx);

    let mut nil_attempt_ctx = request_context(&signed_pol, Operation::Prepare);
    nil_attempt_ctx.attempt.as_mut().unwrap().attempt_id = Uuid::nil();
    assert!(nil_attempt_ctx.validate().is_err());

    let mut verifier_policy = fixture();
    verifier_policy.verifier = Some(VerifierPolicy {
        id: "v".into(),
        version: 1,
        policy_data: Payload::default(),
    });
    verifier_policy
        .grants
        .insert("v-sign".into(), bip340_grant(Repetition::Once));
    verifier_policy.validate().unwrap();

    let exact_prior = PrepareEscrowRequest {
        schema_version: SCHEMA_VERSION,
        binding_receipt: Payload::new(vec![1]).unwrap(),
        action_id: "v-sign".into(),
        attempt: ActionAttempt {
            attempt_id: Uuid::now_v7(),
            signing_session_id: None,
        },
        action: None,
        action_parameters: Payload::default(),
        prior_preparation_receipts: vec![Payload::new(vec![2]).unwrap(); MAX_ACTIONS],
    };
    exact_prior.validate(&verifier_policy).unwrap();
    let mut over_prior = exact_prior.clone();
    over_prior
        .prior_preparation_receipts
        .push(Payload::new(vec![2]).unwrap());
    assert!(over_prior.validate(&verifier_policy).is_err());

    let mut caller_action = exact_prior;
    caller_action.action = Some(Action::SignBip340 {
        scope: bip340_scope(key(2), 1),
    });
    let err = caller_action.validate(&verifier_policy).unwrap_err();
    assert!(err
        .to_string()
        .contains("Verifier action cannot be supplied by the caller"));

    let valid_exec = ExecuteEscrowRequest {
        schema_version: SCHEMA_VERSION,
        prepared_receipt: Payload::new(vec![9]).unwrap(),
        proof: ConditionProof::HashlockPreimage {
            preimage: vec![4; 32],
        },
    };
    valid_exec.validate().unwrap();
    assert!(ExecuteEscrowRequest {
        schema_version: SCHEMA_VERSION,
        prepared_receipt: Payload::default(),
        proof: ConditionProof::None,
    }
    .validate()
    .is_err());
    assert!(ExecuteEscrowRequest {
        schema_version: SCHEMA_VERSION,
        prepared_receipt: Payload::new(vec![9]).unwrap(),
        proof: ConditionProof::HashlockPreimage { preimage: vec![] },
    }
    .validate()
    .is_err());

    let valid_receipt_ctx = ReceiptContext {
        schema_version: SCHEMA_VERSION,
        enclave_id: crate::EnclaveId::new(1),
        enclave_key_epoch: 1,
        request: request_context(&signed_pol, Operation::Bind),
        request_digest: [5; 32],
    };
    valid_receipt_ctx.validate().unwrap();
    let mut bad_receipt_ctx = valid_receipt_ctx.clone();
    bad_receipt_ctx.schema_version = 999;
    assert!(bad_receipt_ctx.validate().is_err());
    let mut bad_receipt_req = valid_receipt_ctx;
    bad_receipt_req.request.request_id = Uuid::nil();
    assert!(bad_receipt_req.validate().is_err());
}
