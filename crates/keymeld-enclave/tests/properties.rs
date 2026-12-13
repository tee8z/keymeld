//! Property-based tests for `keymeld-enclave` MuSig2 key aggregation,
//! taproot tweak consistency, and nonce uniqueness invariants.

use std::collections::{BTreeMap, BTreeSet};

use keymeld_core::crypto::KeyMaterial;
use keymeld_core::protocol::{
    AdaptorConfig, FinalizedData, NonceData, SubsetDefinition, TaprootTweak,
};
use keymeld_core::{SessionId, UserId};
use keymeld_enclave::musig::types::{BatchItemData, ParticipantSettings};
use keymeld_enclave::musig::MusigProcessor;
use musig2::secp::MaybeScalar;
use musig2::{AdaptorSignature, LiftedSignature};
use proptest::prelude::*;
use secp256k1::{PublicKey, SecretKey, SECP256K1};
use uuid::Uuid;

fn secret_key_strategy() -> impl Strategy<Value = SecretKey> {
    any::<[u8; 32]>().prop_filter_map("valid secp256k1 secret key", |bytes| {
        SecretKey::from_byte_array(bytes).ok()
    })
}

fn tweak_strategy() -> impl Strategy<Value = TaprootTweak> {
    prop_oneof![
        Just(TaprootTweak::None),
        Just(TaprootTweak::UnspendableTaproot),
        any::<[u8; 32]>()
            .prop_map(|merkle_root| TaprootTweak::TaprootWithMerkleRoot { merkle_root }),
        secret_key_strategy().prop_map(|sk| TaprootTweak::PlainTweak {
            tweak: sk.secret_bytes(),
        }),
        secret_key_strategy().prop_map(|sk| TaprootTweak::XOnlyTweak {
            tweak: sk.secret_bytes(),
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn musig_key_aggregation_is_invariant_to_participant_insertion_order(
        keys in prop::collection::vec(secret_key_strategy(), 2..=5),
        tweak in tweak_strategy(),
        rotate in 0usize..5usize,
    ) {
        // Ensure all participant public keys are distinct.
        let unique_pks: BTreeSet<[u8; 33]> = keys
            .iter()
            .map(|sk| sk.public_key(SECP256K1).serialize())
            .collect();
        prop_assume!(unique_pks.len() == keys.len());

        let session_id = SessionId::new_v7();
        let participants: Vec<(UserId, secp256k1::PublicKey)> = keys
            .iter()
            .enumerate()
            .map(|(i, sk)| {
                let uid = UserId::from(Uuid::from_u128(1000 + i as u128));
                (uid, sk.public_key(SECP256K1))
            })
            .collect();
        let all_ids: Vec<UserId> = participants.iter().map(|(id, _)| id.clone()).collect();

        let aggregate = |order: &[(UserId, secp256k1::PublicKey)]| -> Vec<u8> {
            let mut proc = MusigProcessor::new(
                &session_id,
                tweak.clone(),
                Some(order.len()),
                all_ids.clone(),
            );
            for (uid, pk) in order {
                proc.add_participant(uid.clone(), *pk).unwrap();
            }
            proc.create_key_aggregation_context(&session_id).unwrap();
            proc.get_aggregate_pubkey().unwrap().serialize().to_vec()
        };

        let mut rotated = participants.clone();
        let shift = rotate % rotated.len();
        rotated.rotate_left(shift);

        let mut reversed = participants.clone();
        reversed.reverse();

        let agg_orig = aggregate(&participants);
        let agg_rot = aggregate(&rotated);
        let agg_rev = aggregate(&reversed);

        prop_assert_eq!(&agg_orig, &agg_rot);
        prop_assert_eq!(&agg_orig, &agg_rev);
        prop_assert_eq!(agg_orig.len(), 33);
    }

    #[test]
    fn musig_batch_nonces_are_unique_across_items_adaptors_and_restarts(
        sk in secret_key_strategy(),
        adaptor_sk in secret_key_strategy(),
        n_regular in 1usize..=6usize,
        n_adaptors in 1usize..=4usize,
        msg in any::<[u8; 32]>(),
    ) {
        let session_id = SessionId::new_v7();
        let user_id = UserId::from(Uuid::from_u128(42));
        let pk = sk.public_key(SECP256K1);
        let key_mat = KeyMaterial::new(sk.secret_bytes().to_vec());
        let adaptor_hex = hex::encode(adaptor_sk.public_key(SECP256K1).serialize());

        let mut items = BTreeMap::new();
        for i in 0..n_regular {
            let id = Uuid::from_u128(100 + i as u128);
            items.insert(
                id,
                BatchItemData {
                    batch_item_id: id,
                    message: msg.to_vec(),
                    adaptor_configs: vec![],
                    adaptor_final_signatures: BTreeMap::new(),
                    taproot_tweak: TaprootTweak::None,
                    subset_id: None,
                },
            );
        }
        let adaptor_item_id = Uuid::from_u128(999);
        let configs: Vec<AdaptorConfig> = (0..n_adaptors)
            .map(|j| {
                let mut cfg = AdaptorConfig::single(adaptor_hex.clone());
                cfg.adaptor_id = Uuid::from_u128(2000 + j as u128);
                cfg
            })
            .collect();
        items.insert(
            adaptor_item_id,
            BatchItemData {
                batch_item_id: adaptor_item_id,
                message: msg.to_vec(),
                adaptor_configs: configs,
                adaptor_final_signatures: BTreeMap::new(),
                taproot_tweak: TaprootTweak::None,
                subset_id: None,
            },
        );

        let mut seen = BTreeSet::new();
        // Run two independent processor instances with the exact same inputs (simulating crash+restart).
        for _round in 0..2 {
            let mut proc = MusigProcessor::new(
                &session_id,
                TaprootTweak::None,
                Some(1),
                vec![user_id.clone()],
            );
            proc.add_participant(user_id.clone(), pk).unwrap();
            proc.create_key_aggregation_context(&session_id).unwrap();
            proc.set_batch_items(items.clone()).unwrap();

            let nonces = proc.generate_batch_nonces(&user_id, 0, &key_mat).unwrap();
            for nonce in nonces.values() {
                match nonce {
                    NonceData::Regular(n) => {
                        prop_assert!(
                            seen.insert(n.serialize()),
                            "duplicate MuSig2 regular public nonce"
                        );
                    }
                    NonceData::Adaptor(list) => {
                        prop_assert_eq!(list.len(), n_adaptors);
                        for (_, n) in list {
                            prop_assert!(
                                seen.insert(n.serialize()),
                                "duplicate MuSig2 adaptor public nonce"
                            );
                        }
                    }
                    NonceData::Batch(_) => prop_assert!(false, "unexpected nested batch nonce"),
                }
            }
        }
        prop_assert_eq!(seen.len(), 2 * (n_regular + n_adaptors));
    }

    #[test]
    fn musig_full_2_of_2_and_3_of_3_signing_verifies_under_all_taproot_tweaks(
        keys in prop::collection::vec(secret_key_strategy(), 2..=3),
        tweak in tweak_strategy(),
        msg in any::<[u8; 32]>(),
    ) {
        let unique_pks: BTreeSet<[u8; 33]> = keys
            .iter()
            .map(|sk| sk.public_key(SECP256K1).serialize())
            .collect();
        prop_assume!(unique_pks.len() == keys.len());

        let session_id = SessionId::new_v7();
        let users: Vec<UserId> = (0..keys.len())
            .map(|i| UserId::from(Uuid::from_u128(5000 + i as u128)))
            .collect();

        let mut proc = MusigProcessor::new(
            &session_id,
            tweak.clone(),
            Some(users.len()),
            users.clone(),
        );
        for (user, sk) in users.iter().zip(&keys) {
            proc.add_participant(user.clone(), sk.public_key(SECP256K1))
                .unwrap();
        }
        proc.create_key_aggregation_context(&session_id).unwrap();

        let ordered = proc.get_session_metadata_public().get_all_participant_ids();
        for (user, sk) in users.iter().zip(&keys) {
            let index = ordered.iter().position(|id| id == user).unwrap();
            proc.store_user_private_key(
                user,
                KeyMaterial::new(sk.secret_bytes().to_vec()),
                index,
                user == &users[0],
                ParticipantSettings::default(),
            )
            .unwrap();
        }

        let item_id = Uuid::now_v7();
        proc.set_batch_items(BTreeMap::from([(
            item_id,
            BatchItemData {
                batch_item_id: item_id,
                message: msg.to_vec(),
                adaptor_configs: vec![],
                adaptor_final_signatures: BTreeMap::new(),
                taproot_tweak: tweak,
                subset_id: None,
            },
        )]))
        .unwrap();

        let mut nonces = Vec::new();
        for user in &users {
            let data = proc.get_user_session_data(user).unwrap();
            nonces.push((
                user.clone(),
                proc.generate_batch_nonces(
                    user,
                    data.signer_index,
                    data.private_key.as_ref().unwrap(),
                )
                .unwrap(),
            ));
        }
        for (user, user_nonces) in nonces {
            proc.store_batch_nonces(&user, user_nonces).unwrap();
        }
        proc.check_nonce_completion().unwrap();
        for user in &users {
            proc.finalize_batch_nonce_rounds(user).unwrap();
        }
        let partials: Vec<_> = users
            .iter()
            .map(|user| {
                (
                    user.clone(),
                    proc.get_user_batch_partial_signatures(user).unwrap(),
                )
            })
            .collect();
        for (user, user_partials) in partials {
            proc.add_batch_partial_signatures(&user, user_partials)
                .unwrap();
        }

        let aggregate = proc.get_aggregate_pubkey().unwrap();
        let results = proc.finalize_batch(&users[0]).unwrap();
        let FinalizedData::FinalSignature(sig_bytes) = &results[&item_id] else {
            return Err(TestCaseError::fail("expected FinalSignature"));
        };
        let sig: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
        prop_assert!(musig2::verify_single(aggregate, sig, msg).is_ok());

        let mut wrong_msg = msg;
        wrong_msg[0] ^= 1;
        prop_assert!(musig2::verify_single(aggregate, sig, wrong_msg).is_err());
    }

    #[test]
    fn musig_2_of_3_subset_signing_verifies_against_subset_aggregate_without_third_signer(
        sk0 in secret_key_strategy(),
        sk1 in secret_key_strategy(),
        sk2 in secret_key_strategy(),
        tweak in tweak_strategy(),
        msg in any::<[u8; 32]>(),
    ) {
        let keys = [sk0, sk1, sk2];
        let unique_pks: BTreeSet<[u8; 33]> = keys
            .iter()
            .map(|sk| sk.public_key(SECP256K1).serialize())
            .collect();
        prop_assume!(unique_pks.len() == 3);

        let session_id = SessionId::new_v7();
        let users: Vec<UserId> = (0..3)
            .map(|i| UserId::from(Uuid::from_u128(7000 + i as u128)))
            .collect();
        let subset_id = Uuid::now_v7();
        let subset_members = vec![users[0].clone(), users[1].clone()];

        let mut proc = MusigProcessor::new(
            &session_id,
            tweak.clone(),
            Some(3),
            users.clone(),
        );
        for (user, sk) in users.iter().zip(&keys) {
            proc.add_participant(user.clone(), sk.public_key(SECP256K1))
                .unwrap();
        }
        proc.set_subset_definitions(vec![SubsetDefinition {
            subset_id,
            participants: subset_members.clone(),
        }]);
        proc.create_key_aggregation_context(&session_id).unwrap();
        proc.compute_subset_aggregates().unwrap();

        let ordered = proc.get_session_metadata_public().get_all_participant_ids();
        for (user, sk) in users.iter().zip(&keys) {
            let index = ordered.iter().position(|id| id == user).unwrap();
            proc.store_user_private_key(
                user,
                KeyMaterial::new(sk.secret_bytes().to_vec()),
                index,
                user == &users[0],
                ParticipantSettings::default(),
            )
            .unwrap();
        }

        let item_id = Uuid::now_v7();
        proc.set_batch_items(BTreeMap::from([(
            item_id,
            BatchItemData {
                batch_item_id: item_id,
                message: msg.to_vec(),
                adaptor_configs: vec![],
                adaptor_final_signatures: BTreeMap::new(),
                taproot_tweak: tweak,
                subset_id: Some(subset_id),
            },
        )]))
        .unwrap();

        // Only the 2 subset members generate nonces and partial signatures; users[2] is omitted.
        let mut nonces = Vec::new();
        for user in &subset_members {
            let data = proc.get_user_session_data(user).unwrap();
            nonces.push((
                user.clone(),
                proc.generate_batch_nonces(
                    user,
                    data.signer_index,
                    data.private_key.as_ref().unwrap(),
                )
                .unwrap(),
            ));
        }
        for (user, user_nonces) in nonces {
            proc.store_batch_nonces(&user, user_nonces).unwrap();
        }
        proc.check_nonce_completion().unwrap();
        for user in &subset_members {
            proc.finalize_batch_nonce_rounds(user).unwrap();
        }
        let partials: Vec<_> = subset_members
            .iter()
            .map(|user| {
                (
                    user.clone(),
                    proc.get_user_batch_partial_signatures(user).unwrap(),
                )
            })
            .collect();
        for (user, user_partials) in partials {
            proc.add_batch_partial_signatures(&user, user_partials)
                .unwrap();
        }

        let subset_agg: PublicKey = proc
            .get_subset_key_agg_ctx(&subset_id)
            .unwrap()
            .aggregated_pubkey();
        let full_agg = proc.get_aggregate_pubkey().unwrap();
        let results = proc.finalize_batch(&users[0]).unwrap();
        let FinalizedData::FinalSignature(sig_bytes) = &results[&item_id] else {
            return Err(TestCaseError::fail("expected FinalSignature"));
        };
        let sig: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
        prop_assert!(musig2::verify_single(subset_agg, sig, msg).is_ok());
        prop_assert!(musig2::verify_single(full_agg, sig, msg).is_err());
    }

    #[test]
    fn musig_adaptor_signature_verifies_adapts_and_reveals_exact_secret(
        sk0 in secret_key_strategy(),
        sk1 in secret_key_strategy(),
        adaptor_sk in secret_key_strategy(),
        wrong_adaptor_sk in secret_key_strategy(),
        tweak in tweak_strategy(),
        msg in any::<[u8; 32]>(),
    ) {
        prop_assume!(sk0.secret_bytes() != sk1.secret_bytes());
        prop_assume!(adaptor_sk.secret_bytes() != wrong_adaptor_sk.secret_bytes());

        let keys = [sk0, sk1];
        let session_id = SessionId::new_v7();
        let users = vec![
            UserId::from(Uuid::from_u128(9000)),
            UserId::from(Uuid::from_u128(9001)),
        ];
        let adaptor_point = adaptor_sk.public_key(SECP256K1);
        let adaptor_cfg = AdaptorConfig::single(hex::encode(adaptor_point.serialize()));

        let mut proc = MusigProcessor::new(
            &session_id,
            tweak.clone(),
            Some(2),
            users.clone(),
        );
        for (user, sk) in users.iter().zip(&keys) {
            proc.add_participant(user.clone(), sk.public_key(SECP256K1))
                .unwrap();
        }
        proc.create_key_aggregation_context(&session_id).unwrap();
        let ordered = proc.get_session_metadata_public().get_all_participant_ids();
        for (user, sk) in users.iter().zip(&keys) {
            let index = ordered.iter().position(|id| id == user).unwrap();
            proc.store_user_private_key(
                user,
                KeyMaterial::new(sk.secret_bytes().to_vec()),
                index,
                user == &users[0],
                ParticipantSettings::default(),
            )
            .unwrap();
        }

        let item_id = Uuid::now_v7();
        proc.set_batch_items(BTreeMap::from([(
            item_id,
            BatchItemData {
                batch_item_id: item_id,
                message: msg.to_vec(),
                adaptor_configs: vec![adaptor_cfg],
                adaptor_final_signatures: BTreeMap::new(),
                taproot_tweak: tweak,
                subset_id: None,
            },
        )]))
        .unwrap();

        let mut nonces = Vec::new();
        for user in &users {
            let data = proc.get_user_session_data(user).unwrap();
            nonces.push((
                user.clone(),
                proc.generate_batch_nonces(
                    user,
                    data.signer_index,
                    data.private_key.as_ref().unwrap(),
                )
                .unwrap(),
            ));
        }
        for (user, user_nonces) in nonces {
            proc.store_batch_nonces(&user, user_nonces).unwrap();
        }
        proc.check_nonce_completion().unwrap();
        for user in &users {
            proc.finalize_batch_nonce_rounds(user).unwrap();
        }
        let partials: Vec<_> = users
            .iter()
            .map(|user| {
                (
                    user.clone(),
                    proc.get_user_batch_partial_signatures(user).unwrap(),
                )
            })
            .collect();
        for (user, user_partials) in partials {
            proc.add_batch_partial_signatures(&user, user_partials)
                .unwrap();
        }

        let aggregate = proc.get_aggregate_pubkey().unwrap();
        let results = proc.finalize_batch(&users[0]).unwrap();
        let FinalizedData::AdaptorSignatures(sigs) = &results[&item_id] else {
            return Err(TestCaseError::fail("expected AdaptorSignatures"));
        };
        prop_assert_eq!(sigs.len(), 1);

        let adaptor_sig = AdaptorSignature::from_bytes(&sigs[0].1).unwrap();
        prop_assert!(
            musig2::adaptor::verify_single(aggregate, &adaptor_sig, msg, adaptor_point).is_ok()
        );

        let adapted: LiftedSignature = adaptor_sig.adapt(adaptor_sk).unwrap();
        prop_assert!(musig2::verify_single(aggregate, adapted, msg).is_ok());

        let revealed: MaybeScalar = adaptor_sig.reveal_secret(&adapted).unwrap();
        prop_assert_eq!(revealed, MaybeScalar::from(adaptor_sk));

        if let Some(wrong_adapted) = adaptor_sig.adapt::<LiftedSignature>(wrong_adaptor_sk) {
            prop_assert!(musig2::verify_single(aggregate, wrong_adapted, msg).is_err());
        }
    }
}
