//! Property-based tests for `keymeld-enclave` MuSig2 key aggregation,
//! taproot tweak consistency, and nonce uniqueness invariants.

use std::collections::{BTreeMap, BTreeSet};

use keymeld_core::crypto::KeyMaterial;
use keymeld_core::protocol::{AdaptorConfig, NonceData, TaprootTweak};
use keymeld_core::{SessionId, UserId};
use keymeld_enclave::musig::types::BatchItemData;
use keymeld_enclave::musig::MusigProcessor;
use proptest::prelude::*;
use secp256k1::{SecretKey, SECP256K1};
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
}
