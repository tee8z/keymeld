//! User Key Command Handler
//!
//! Handles UserKeyCommand dispatching for:
//! - ImportKey: Decrypt ECIES-encrypted private key, validate secp256k1, store in memory
//! - SignSingle: Sign a message with a stored key (Schnorr/ECDSA)
//! - ListKeys: Return key metadata (no public keys)
//! - DeleteKey: Remove from memory
//! - StoreFromKeygen: Copy key from keygen session to UserKeyStore
//! - RestoreKey: Restore key from encrypted persistence record

use keymeld_core::{
    crypto::{SecureCrypto, SessionSecret},
    identifiers::SessionId,
    protocol::{
        CryptoError, DeleteUserKeyCommand, EnclaveError, ImportUserKeyCommand, KeyDeletedResponse,
        KeyImportedResponse, KeyListResponse, KeyRestoredResponse, KeyStoredFromKeygenResponse,
        ListUserKeysCommand, RestoreUserKeyCommand, SignSingleCommand, SignatureType,
        SingleSignatureResponse, StoreKeyFromKeygenCommand, UserKeyCommand, UserKeyInfo,
        UserKeyOutcome, ValidationError,
    },
    KeyMaterial,
};
use secp256k1::{ecdsa::Signature as EcdsaSignature, Message, PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

use tracing::{debug, info, warn};

use super::{
    enclave_context::EnclaveSharedContext,
    user_key_store::{EncryptedUserKeyRecord, UserKeyStore},
};

/// Handle a UserKeyCommand and return the appropriate outcome
pub async fn handle_user_key_command(
    cmd: UserKeyCommand,
    user_key_store: &UserKeyStore,
    enclave_ctx: &EnclaveSharedContext,
    keygen_sessions: Option<
        &dashmap::DashMap<SessionId, crate::operations::context_aware_session::ContextAwareSession>,
    >,
) -> Result<UserKeyOutcome, EnclaveError> {
    match cmd {
        UserKeyCommand::ImportKey(import_cmd) => {
            handle_import_key(import_cmd, user_key_store, enclave_ctx).await
        }
        UserKeyCommand::SignSingle(sign_cmd) => {
            handle_sign_single(sign_cmd, user_key_store, enclave_ctx).await
        }
        UserKeyCommand::ListKeys(list_cmd) => handle_list_keys(list_cmd, user_key_store).await,
        UserKeyCommand::DeleteKey(delete_cmd) => {
            handle_delete_key(delete_cmd, user_key_store).await
        }
        UserKeyCommand::StoreKeyFromKeygen(store_cmd) => {
            handle_store_from_keygen(store_cmd, user_key_store, keygen_sessions, enclave_ctx).await
        }
        UserKeyCommand::RestoreKey(restore_cmd) => {
            handle_restore_key(restore_cmd, user_key_store, enclave_ctx).await
        }
    }
}

/// Handle ImportUserKeyCommand - decrypt ECIES-encrypted private key and store
async fn handle_import_key(
    cmd: ImportUserKeyCommand,
    user_key_store: &UserKeyStore,
    enclave_ctx: &EnclaveSharedContext,
) -> Result<UserKeyOutcome, EnclaveError> {
    info!("Importing key {} for user {}", cmd.key_id, cmd.user_id);

    // Parse the enclave's private key for ECIES decryption
    let enclave_secret_key = SecretKey::from_byte_array(
        enclave_ctx.private_key.as_slice().try_into().map_err(|_| {
            EnclaveError::Crypto(CryptoError::Other(
                "Invalid enclave private key length".to_string(),
            ))
        })?,
    )
    .map_err(|e| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Invalid enclave private key: {}",
            e
        )))
    })?;

    // Decrypt the private key from ECIES ciphertext
    let encrypted_bytes = hex::decode(&cmd.encrypted_private_key).map_err(|e| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Invalid hex in encrypted_private_key: {}",
            e
        )))
    })?;

    let private_key_bytes = SecureCrypto::ecies_decrypt(&enclave_secret_key, &encrypted_bytes)
        .map_err(|e| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "Failed to decrypt private key: {}",
                e
            )))
        })?;

    // Validate it's a valid secp256k1 private key
    if private_key_bytes.len() != 32 {
        return Err(EnclaveError::Crypto(CryptoError::Other(format!(
            "Invalid private key length: expected 32, got {}",
            private_key_bytes.len()
        ))));
    }

    let private_key = KeyMaterial::new(private_key_bytes);

    // Get current timestamp
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Store the key
    let _public_key = user_key_store.store_key(
        cmd.user_id.clone(),
        cmd.key_id.clone(),
        private_key,
        cmd.auth_pubkey,
        None, // No origin keygen session for imported keys
        created_at,
    )?;

    info!(
        "Successfully imported key {} for user {}",
        cmd.key_id, cmd.user_id
    );

    Ok(UserKeyOutcome::KeyImported(KeyImportedResponse {
        user_id: cmd.user_id,
        key_id: cmd.key_id,
    }))
}

const MAX_APPROVAL_TIMESTAMP_AGE_SECS: u64 = 300;
const MAX_APPROVAL_FUTURE_SKEW_SECS: u64 = 30;

/// Format: ECDSA(auth_privkey, SHA256(encrypted_message || key_id || timestamp))
fn validate_approval_signature(
    cmd: &SignSingleCommand,
    auth_pubkey: &[u8],
) -> Result<(), EnclaveError> {
    let secp = Secp256k1::new();

    // Check timestamp freshness
    let current_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if current_time > cmd.approval_timestamp
        && current_time - cmd.approval_timestamp > MAX_APPROVAL_TIMESTAMP_AGE_SECS
    {
        return Err(EnclaveError::Validation(ValidationError::Other(format!(
            "Approval signature has expired (age: {}s, max: {}s)",
            current_time - cmd.approval_timestamp,
            MAX_APPROVAL_TIMESTAMP_AGE_SECS
        ))));
    }

    if cmd.approval_timestamp.saturating_sub(current_time) > MAX_APPROVAL_FUTURE_SKEW_SECS {
        return Err(EnclaveError::Validation(ValidationError::Other(
            "Approval timestamp is too far in the future".to_string(),
        )));
    }

    let mut hasher = Sha256::new();
    hasher.update(cmd.encrypted_message.as_bytes());
    hasher.update(cmd.key_id.to_string().as_bytes());
    hasher.update(cmd.approval_timestamp.to_le_bytes());
    let approval_hash = hasher.finalize();

    // Parse the auth public key
    let pubkey = PublicKey::from_slice(auth_pubkey).map_err(|e| {
        EnclaveError::Validation(ValidationError::Other(format!(
            "Invalid auth_pubkey for key {}: {}",
            cmd.key_id, e
        )))
    })?;

    // Parse the approval signature (ECDSA compact format)
    let signature = EcdsaSignature::from_compact(&cmd.approval_signature).map_err(|e| {
        EnclaveError::Validation(ValidationError::Other(format!(
            "Invalid approval signature format for key {}: {}",
            cmd.key_id, e
        )))
    })?;

    // Create the message for verification
    let approval_hash_array: [u8; 32] = approval_hash.as_slice().try_into().map_err(|_| {
        EnclaveError::Validation(ValidationError::Other(
            "Approval hash is not 32 bytes".to_string(),
        ))
    })?;
    let msg = Message::from_digest(approval_hash_array);

    // Verify the signature
    secp.verify_ecdsa(msg, &signature, &pubkey).map_err(|e| {
        warn!(
            "Approval signature verification failed for key {}: {}",
            cmd.key_id, e
        );
        EnclaveError::Validation(ValidationError::Other(format!(
            "Invalid approval signature for key {}: signature verification failed",
            cmd.key_id
        )))
    })?;

    debug!(
        "Verified approval signature for single-signer key {}",
        cmd.key_id
    );

    Ok(())
}

/// Handle SignSingleCommand - sign a message with a stored key
async fn handle_sign_single(
    cmd: SignSingleCommand,
    user_key_store: &UserKeyStore,
    enclave_ctx: &EnclaveSharedContext,
) -> Result<UserKeyOutcome, EnclaveError> {
    debug!(
        "Single-signer signing for key {} user {}",
        cmd.key_id, cmd.user_id
    );

    // Get the stored key
    let key_entry = user_key_store
        .get_key(&cmd.user_id, &cmd.key_id)
        .ok_or_else(|| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "Key not found: {}:{}",
                cmd.user_id, cmd.key_id
            )))
        })?;

    // Validate the approval signature before proceeding
    validate_approval_signature(&cmd, &key_entry.auth_pubkey)?;

    // Parse the enclave's private key to decrypt the session secret
    let enclave_secret_key = SecretKey::from_byte_array(
        enclave_ctx.private_key.as_slice().try_into().map_err(|_| {
            EnclaveError::Crypto(CryptoError::Other(
                "Invalid enclave private key length".to_string(),
            ))
        })?,
    )
    .map_err(|e| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Invalid enclave private key: {}",
            e
        )))
    })?;

    // Decrypt the session secret
    let encrypted_session_secret = hex::decode(&cmd.encrypted_session_secret).map_err(|e| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Invalid hex in encrypted_session_secret: {}",
            e
        )))
    })?;

    let session_secret_bytes =
        SecureCrypto::ecies_decrypt(&enclave_secret_key, &encrypted_session_secret).map_err(
            |e| {
                EnclaveError::Crypto(CryptoError::Other(format!(
                    "Failed to decrypt session secret: {}",
                    e
                )))
            },
        )?;

    let session_secret_array: [u8; 32] = session_secret_bytes.try_into().map_err(|_| {
        EnclaveError::Crypto(CryptoError::Other(
            "Session secret must be 32 bytes".to_string(),
        ))
    })?;
    let session_secret = SessionSecret::from_bytes(session_secret_array);

    // Decrypt the message using the session secret
    // The encrypted_message is hex-encoded EncryptedData
    let message_hex = keymeld_core::validation::decrypt_session_data(
        &cmd.encrypted_message,
        &hex::encode(session_secret.as_bytes()),
    )
    .map_err(|e| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Failed to decrypt message: {}",
            e
        )))
    })?;

    let message_bytes = hex::decode(&message_hex).map_err(|e| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Invalid hex in decrypted message: {}",
            e
        )))
    })?;

    // Parse the user's private key
    let user_secret_key =
        SecretKey::from_byte_array(key_entry.private_key.as_bytes().try_into().map_err(|_| {
            EnclaveError::Crypto(CryptoError::Other(
                "Invalid stored private key length".to_string(),
            ))
        })?)
        .map_err(|e| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "Invalid stored private key: {}",
                e
            )))
        })?;

    // Sign the message based on signature type
    let secp = Secp256k1::new();
    let signature_bytes = match cmd.signature_type {
        SignatureType::SchnorrBip340 => {
            // BIP-340 Schnorr signature
            let keypair = secp256k1::Keypair::from_secret_key(&secp, &user_secret_key);

            // Hash the message for signing (BIP-340 expects 32-byte message)
            let message_hash: [u8; 32] = if message_bytes.len() == 32 {
                message_bytes.clone().try_into().map_err(|_| {
                    EnclaveError::Crypto(CryptoError::Other("Message must be 32 bytes".to_string()))
                })?
            } else {
                Sha256::digest(&message_bytes).into()
            };

            // sign_schnorr in 0.31.x takes &[u8] directly
            let sig = secp.sign_schnorr(&message_hash, &keypair);
            sig.to_byte_array().to_vec()
        }
        SignatureType::Ecdsa => {
            // ECDSA signature
            let message_hash: [u8; 32] = if message_bytes.len() == 32 {
                message_bytes.clone().try_into().map_err(|_| {
                    EnclaveError::Crypto(CryptoError::Other("Message must be 32 bytes".to_string()))
                })?
            } else {
                Sha256::digest(&message_bytes).into()
            };

            let msg = Message::from_digest(message_hash);

            // sign_ecdsa in 0.31.x takes impl Into<Message>, so pass msg not &msg
            let sig: EcdsaSignature = secp.sign_ecdsa(msg, &user_secret_key);
            sig.serialize_compact().to_vec()
        }
    };

    // Encrypt the signature with the session secret using "signature" context
    // so client can decrypt with decrypt_signature_with_secret()
    let encrypted_signature = session_secret
        .encrypt(&signature_bytes, "signature")
        .map_err(|e| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "Failed to encrypt signature: {}",
                e
            )))
        })?;

    debug!(
        "Successfully signed message for key {} (type: {:?})",
        cmd.key_id, cmd.signature_type
    );

    Ok(UserKeyOutcome::SingleSignature(SingleSignatureResponse {
        user_id: cmd.user_id,
        key_id: cmd.key_id,
        encrypted_signature: encrypted_signature.to_hex().map_err(|e| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "Failed to hex-encode encrypted signature: {}",
                e
            )))
        })?,
        signature_type: cmd.signature_type,
    }))
}

/// Handle ListUserKeysCommand - return key metadata for a user
async fn handle_list_keys(
    cmd: ListUserKeysCommand,
    user_key_store: &UserKeyStore,
) -> Result<UserKeyOutcome, EnclaveError> {
    let keys = user_key_store.list_user_keys(&cmd.user_id);

    let key_infos: Vec<UserKeyInfo> = keys
        .into_iter()
        .map(|k| UserKeyInfo {
            key_id: k.key_id,
            user_id: k.user_id,
            origin_keygen_session_id: k.origin_keygen_session_id,
            created_at: k.created_at,
        })
        .collect();

    Ok(UserKeyOutcome::KeyList(KeyListResponse {
        user_id: cmd.user_id,
        keys: key_infos,
    }))
}

/// Handle DeleteUserKeyCommand - remove a key from the store
async fn handle_delete_key(
    cmd: DeleteUserKeyCommand,
    user_key_store: &UserKeyStore,
) -> Result<UserKeyOutcome, EnclaveError> {
    let deleted = user_key_store.delete_key(&cmd.user_id, &cmd.key_id);

    if deleted {
        info!("Deleted key {} for user {}", cmd.key_id, cmd.user_id);
    } else {
        warn!(
            "Key {} for user {} not found for deletion",
            cmd.key_id, cmd.user_id
        );
    }

    Ok(UserKeyOutcome::KeyDeleted(KeyDeletedResponse {
        user_id: cmd.user_id,
        key_id: cmd.key_id,
    }))
}

/// Handle StoreKeyFromKeygenCommand - copy key from keygen session to UserKeyStore
async fn handle_store_from_keygen(
    cmd: StoreKeyFromKeygenCommand,
    user_key_store: &UserKeyStore,
    keygen_sessions: Option<
        &dashmap::DashMap<SessionId, crate::operations::context_aware_session::ContextAwareSession>,
    >,
    enclave_ctx: &EnclaveSharedContext,
) -> Result<UserKeyOutcome, EnclaveError> {
    let keygen_sessions = keygen_sessions.ok_or_else(|| {
        EnclaveError::Crypto(CryptoError::Other(
            "Keygen sessions not available".to_string(),
        ))
    })?;

    // Get the keygen session
    let session = keygen_sessions.get(&cmd.keygen_session_id).ok_or_else(|| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "Keygen session not found: {}",
            cmd.keygen_session_id
        )))
    })?;

    let processor = match &session.status {
        crate::operations::states::OperatorStatus::Keygen(
            crate::operations::states::KeygenStatus::Completed(completed),
        ) => completed.musig_processor(),
        _ => {
            return Err(EnclaveError::Validation(ValidationError::Other(
                "Only completed keygen sessions can export an authorized key".into(),
            )))
        }
    };

    // Get the user's session data from the processor
    let user_session = processor
        .get_user_session_data(&cmd.user_id)
        .ok_or_else(|| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "User {} not found in keygen session {}",
                cmd.user_id, cmd.keygen_session_id
            )))
        })?;

    if user_session.escrow.is_some() {
        return Err(EnclaveError::Validation(ValidationError::Other(
            "Escrow-authorized keys cannot be exported to an unrestricted signer".into(),
        )));
    }
    // A stored key authenticates with an auth key derived from its origin session, and a
    // deposit's derives from its deposit scope instead.
    if processor
        .get_session_metadata_public()
        .authorization_manifest
        .as_ref()
        .is_some_and(|manifest| manifest.manifest.deposit_scope.is_some())
    {
        return Err(EnclaveError::Validation(ValidationError::Other(
            "Keys registered as deposits cannot be stored from their session".into(),
        )));
    }

    // Get the private key from the user session
    let private_key = user_session.private_key.clone().ok_or_else(|| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "No private key available for user {} in keygen session {}",
            cmd.user_id, cmd.keygen_session_id
        )))
    })?;

    // Get the auth_pubkey from the keygen session
    let auth_pubkey = user_session.auth_pubkey.clone().ok_or_else(|| {
        EnclaveError::Crypto(CryptoError::Other(format!(
            "No auth_pubkey available for user {} in keygen session {}",
            cmd.user_id, cmd.keygen_session_id
        )))
    })?;

    // Get current timestamp
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    keymeld_core::request_auth::RequestAuth::parse(&cmd.authorization)
        .and_then(|proof| {
            proof.verify(
                keymeld_core::request_auth::AuthKind::User,
                &cmd.auth_scope()?,
                &cmd.user_id.to_string(),
                &PublicKey::from_slice(&auth_pubkey)
                    .map_err(keymeld_core::KeyMeldError::InvalidKey)?,
                created_at,
            )
        })
        .map_err(|e| EnclaveError::Validation(ValidationError::Other(e.to_string())))?;

    // Store the key with origin keygen session reference
    user_key_store.store_key(
        cmd.user_id.clone(),
        cmd.key_id.clone(),
        private_key,
        auth_pubkey,
        Some(cmd.keygen_session_id.clone()),
        created_at,
    )?;

    // Export the key for gateway persistence
    let encrypted_record =
        user_key_store.export_key_for_persistence(&cmd.user_id, &cmd.key_id, enclave_ctx)?;

    info!(
        "Stored key {} from keygen session {} for user {}",
        cmd.key_id, cmd.keygen_session_id, cmd.user_id
    );

    Ok(UserKeyOutcome::KeyStoredFromKeygen(
        KeyStoredFromKeygenResponse {
            user_id: cmd.user_id,
            key_id: cmd.key_id,
            keygen_session_id: cmd.keygen_session_id,
            encrypted_private_key: hex::encode(&encrypted_record.encrypted_private_key),
        },
    ))
}

/// Handle RestoreUserKeyCommand - restore key from encrypted persistence record
async fn handle_restore_key(
    cmd: RestoreUserKeyCommand,
    user_key_store: &UserKeyStore,
    enclave_ctx: &EnclaveSharedContext,
) -> Result<UserKeyOutcome, EnclaveError> {
    let record = EncryptedUserKeyRecord {
        user_id: cmd.user_id.clone(),
        key_id: cmd.key_id.clone(),
        encrypted_private_key: hex::decode(&cmd.encrypted_private_key).map_err(|e| {
            EnclaveError::Crypto(CryptoError::Other(format!(
                "Invalid hex in encrypted_private_key: {}",
                e
            )))
        })?,
        auth_pubkey: cmd.auth_pubkey,
        origin_keygen_session_id: cmd.origin_keygen_session_id.clone(),
        created_at: cmd.created_at,
    };

    user_key_store.restore_key(&record, enclave_ctx)?;

    info!(
        "Restored key {} for user {} (from keygen: {:?})",
        cmd.key_id, cmd.user_id, cmd.origin_keygen_session_id
    );

    Ok(UserKeyOutcome::KeyRestored(KeyRestoredResponse {
        user_id: cmd.user_id,
        key_id: cmd.key_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keymeld_core::{identifiers::KeyId, EnclaveId, UserId};

    /// Create a valid approval signature for testing
    fn create_approval_signature(
        auth_secret_key: &SecretKey,
        encrypted_message: &str,
        key_id: &KeyId,
        timestamp: u64,
    ) -> Vec<u8> {
        let secp = Secp256k1::new();

        // Construct the approval hash: SHA256(encrypted_message || key_id || timestamp)
        let mut hasher = Sha256::new();
        hasher.update(encrypted_message.as_bytes());
        hasher.update(key_id.to_string().as_bytes());
        hasher.update(timestamp.to_le_bytes());
        let approval_hash = hasher.finalize();

        let approval_hash_array: [u8; 32] = approval_hash.as_slice().try_into().unwrap();
        let msg = Message::from_digest(approval_hash_array);

        let sig = secp.sign_ecdsa(msg, auth_secret_key);
        sig.serialize_compact().to_vec()
    }

    #[test]
    fn test_validate_approval_signature_success() {
        let secp = Secp256k1::new();
        let (auth_secret_key, auth_public_key) = secp.generate_keypair(&mut secp256k1::rand::rng());
        let auth_pubkey = auth_public_key.serialize().to_vec();

        let key_id = KeyId::new_v7();
        let encrypted_message = r#"{"nonce":"abc","ciphertext":"def"}"#.to_string();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let approval_signature =
            create_approval_signature(&auth_secret_key, &encrypted_message, &key_id, timestamp);

        let cmd = SignSingleCommand {
            user_id: UserId::new_v7(),
            key_id,
            encrypted_message,
            signature_type: SignatureType::SchnorrBip340,
            encrypted_session_secret: "dummy".to_string(),
            approval_signature,
            approval_timestamp: timestamp,
        };

        let result = validate_approval_signature(&cmd, &auth_pubkey);
        assert!(
            result.is_ok(),
            "Valid approval signature should pass: {:?}",
            result
        );
    }

    #[test]
    fn test_validate_approval_signature_expired() {
        let secp = Secp256k1::new();
        let (auth_secret_key, auth_public_key) = secp.generate_keypair(&mut secp256k1::rand::rng());
        let auth_pubkey = auth_public_key.serialize().to_vec();

        let key_id = KeyId::new_v7();
        let encrypted_message = r#"{"nonce":"abc","ciphertext":"def"}"#.to_string();
        // Use a timestamp from 10 minutes ago (expired)
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 600;

        let approval_signature =
            create_approval_signature(&auth_secret_key, &encrypted_message, &key_id, timestamp);

        let cmd = SignSingleCommand {
            user_id: UserId::new_v7(),
            key_id,
            encrypted_message,
            signature_type: SignatureType::SchnorrBip340,
            encrypted_session_secret: "dummy".to_string(),
            approval_signature,
            approval_timestamp: timestamp,
        };

        let result = validate_approval_signature(&cmd, &auth_pubkey);
        assert!(result.is_err(), "Expired approval should fail");
        let err = result.unwrap_err();
        assert!(
            format!("{:?}", err).contains("expired"),
            "Error should mention expiration: {:?}",
            err
        );
    }

    #[test]
    fn test_validate_approval_signature_future() {
        let secp = Secp256k1::new();
        let (auth_secret_key, auth_public_key) = secp.generate_keypair(&mut secp256k1::rand::rng());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for timestamp in [now + 600, 4_102_444_800, u64::MAX] {
            let key_id = KeyId::new_v7();
            let encrypted_message = "future-approval-ciphertext".to_string();
            let approval_signature =
                create_approval_signature(&auth_secret_key, &encrypted_message, &key_id, timestamp);
            let cmd = SignSingleCommand {
                user_id: UserId::new_v7(),
                key_id,
                encrypted_message,
                signature_type: SignatureType::SchnorrBip340,
                encrypted_session_secret: "dummy".to_string(),
                approval_signature,
                approval_timestamp: timestamp,
            };
            let error =
                validate_approval_signature(&cmd, &auth_public_key.serialize()).unwrap_err();
            assert!(error.to_string().contains("future"), "{error}");
        }
    }

    #[test]
    fn test_validate_approval_signature_wrong_key() {
        let secp = Secp256k1::new();
        let (auth_secret_key, _) = secp.generate_keypair(&mut secp256k1::rand::rng());
        // Use a different public key than the one that signed
        let (_, wrong_public_key) = secp.generate_keypair(&mut secp256k1::rand::rng());
        let wrong_auth_pubkey = wrong_public_key.serialize().to_vec();

        let key_id = KeyId::new_v7();
        let encrypted_message = r#"{"nonce":"abc","ciphertext":"def"}"#.to_string();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let approval_signature =
            create_approval_signature(&auth_secret_key, &encrypted_message, &key_id, timestamp);

        let cmd = SignSingleCommand {
            user_id: UserId::new_v7(),
            key_id,
            encrypted_message,
            signature_type: SignatureType::SchnorrBip340,
            encrypted_session_secret: "dummy".to_string(),
            approval_signature,
            approval_timestamp: timestamp,
        };

        let result = validate_approval_signature(&cmd, &wrong_auth_pubkey);
        assert!(result.is_err(), "Wrong public key should fail verification");
        let err = result.unwrap_err();
        assert!(
            format!("{:?}", err).contains("verification failed"),
            "Error should mention verification failure: {:?}",
            err
        );
    }

    #[test]
    fn test_validate_approval_signature_tampered_message() {
        let secp = Secp256k1::new();
        let (auth_secret_key, auth_public_key) = secp.generate_keypair(&mut secp256k1::rand::rng());
        let auth_pubkey = auth_public_key.serialize().to_vec();

        let key_id = KeyId::new_v7();
        let encrypted_message = r#"{"nonce":"abc","ciphertext":"def"}"#.to_string();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Sign with original message
        let approval_signature =
            create_approval_signature(&auth_secret_key, &encrypted_message, &key_id, timestamp);

        // But send a different message
        let tampered_message = r#"{"nonce":"abc","ciphertext":"TAMPERED"}"#.to_string();

        let cmd = SignSingleCommand {
            user_id: UserId::new_v7(),
            key_id,
            encrypted_message: tampered_message,
            signature_type: SignatureType::SchnorrBip340,
            encrypted_session_secret: "dummy".to_string(),
            approval_signature,
            approval_timestamp: timestamp,
        };

        let result = validate_approval_signature(&cmd, &auth_pubkey);
        assert!(result.is_err(), "Tampered message should fail verification");
    }

    #[test]
    fn test_validate_approval_signature_invalid_format() {
        let secp = Secp256k1::new();
        let (_, auth_public_key) = secp.generate_keypair(&mut secp256k1::rand::rng());
        let auth_pubkey = auth_public_key.serialize().to_vec();

        let key_id = KeyId::new_v7();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let cmd = SignSingleCommand {
            user_id: UserId::new_v7(),
            key_id,
            encrypted_message: "test".to_string(),
            signature_type: SignatureType::SchnorrBip340,
            encrypted_session_secret: "dummy".to_string(),
            approval_signature: vec![1, 2, 3], // Invalid signature format
            approval_timestamp: timestamp,
        };

        let result = validate_approval_signature(&cmd, &auth_pubkey);
        assert!(result.is_err(), "Invalid signature format should fail");
        let err = result.unwrap_err();
        assert!(
            format!("{:?}", err).contains("Invalid approval signature format"),
            "Error should mention invalid format: {:?}",
            err
        );
    }

    fn handler_enclave_ctx(secret: [u8; 32]) -> EnclaveSharedContext {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_byte_array(secret).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk).serialize().to_vec();
        EnclaveSharedContext::new(
            keymeld_core::identifiers::EnclaveId::new(1),
            pk,
            secret.to_vec(),
            None,
            keymeld_core::managed_socket::config::TimeoutConfig::default(),
        )
    }

    #[tokio::test]
    async fn restore_and_import_commands_reject_corrupt_ecies_wrong_key_bad_len_and_origin_mismatch(
    ) {
        let store = UserKeyStore::new();
        let enclave_a = handler_enclave_ctx([31; 32]);
        let enclave_b = handler_enclave_ctx([32; 32]);
        let user_id = UserId::new_v7();
        let key_id = KeyId::new_v7();
        let origin_session = SessionId::new_v7();
        let user_sk = SecretKey::from_byte_array([33; 32]).unwrap();
        let origin_auth = SecureCrypto::derive_session_auth_keypair(
            &user_sk.secret_bytes(),
            &origin_session.to_string(),
        )
        .unwrap()
        .1
        .serialize()
        .to_vec();
        let single_auth = SecureCrypto::derive_session_auth_keypair(
            &user_sk.secret_bytes(),
            "single_signer_auth",
        )
        .unwrap()
        .1
        .serialize()
        .to_vec();

        let valid_ct_hex = hex::encode(
            SecureCrypto::ecies_encrypt_from_hex(
                &hex::encode(&enclave_a.public_key),
                &user_sk.secret_bytes(),
            )
            .unwrap(),
        );

        // 1. Corrupt hex in RestoreUserKeyCommand.
        let bad_hex = UserKeyCommand::RestoreKey(RestoreUserKeyCommand {
            user_id: user_id.clone(),
            key_id: key_id.clone(),
            encrypted_private_key: "not-valid-hex!".into(),
            auth_pubkey: origin_auth.clone(),
            origin_keygen_session_id: Some(origin_session.clone()),
            created_at: 100,
        });
        assert!(handle_user_key_command(bad_hex, &store, &enclave_a, None)
            .await
            .is_err());

        // 2. Wrong enclave key (post-restart epoch) in RestoreUserKeyCommand.
        let wrong_enclave = UserKeyCommand::RestoreKey(RestoreUserKeyCommand {
            user_id: user_id.clone(),
            key_id: key_id.clone(),
            encrypted_private_key: valid_ct_hex.clone(),
            auth_pubkey: origin_auth.clone(),
            origin_keygen_session_id: Some(origin_session.clone()),
            created_at: 100,
        });
        assert!(
            handle_user_key_command(wrong_enclave, &store, &enclave_b, None)
                .await
                .is_err()
        );

        // 3. origin_keygen_session_id auth_context mismatch in RestoreUserKeyCommand.
        let mismatched_origin = UserKeyCommand::RestoreKey(RestoreUserKeyCommand {
            user_id: user_id.clone(),
            key_id: key_id.clone(),
            encrypted_private_key: valid_ct_hex.clone(),
            auth_pubkey: origin_auth.clone(),
            origin_keygen_session_id: Some(SessionId::new_v7()),
            created_at: 100,
        });
        assert!(
            handle_user_key_command(mismatched_origin, &store, &enclave_a, None)
                .await
                .is_err()
        );

        // 4. ImportUserKeyCommand with invalid decrypted private key length (<32 bytes).
        let short_ct_hex = hex::encode(
            SecureCrypto::ecies_encrypt_from_hex(&hex::encode(&enclave_a.public_key), &[9u8; 16])
                .unwrap(),
        );
        let bad_import = UserKeyCommand::ImportKey(ImportUserKeyCommand {
            user_id: user_id.clone(),
            key_id: KeyId::new_v7(),
            encrypted_private_key: short_ct_hex,
            auth_pubkey: single_auth,
        });
        let err = handle_user_key_command(bad_import, &store, &enclave_a, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Invalid private key length"), "{err}");

        // 5. Valid RestoreUserKeyCommand succeeds and populates the store.
        let valid_restore = UserKeyCommand::RestoreKey(RestoreUserKeyCommand {
            user_id: user_id.clone(),
            key_id: key_id.clone(),
            encrypted_private_key: valid_ct_hex,
            auth_pubkey: origin_auth,
            origin_keygen_session_id: Some(origin_session),
            created_at: 100,
        });
        let outcome = handle_user_key_command(valid_restore, &store, &enclave_a, None)
            .await
            .unwrap();
        assert!(matches!(outcome, UserKeyOutcome::KeyRestored(_)));
        assert!(store.has_key(&user_id, &key_id));
    }

    #[tokio::test]
    async fn import_valid_key_approval_boundaries_and_sign_single_hashing() {
        let store = UserKeyStore::new();
        let (enclave_sk, enclave_pk) = SecureCrypto::generate_enclave_keypair().unwrap();
        let enclave_ctx = EnclaveSharedContext::new(
            EnclaveId::new(1),
            enclave_pk.serialize().to_vec(),
            enclave_sk.secret_bytes().to_vec(),
            None,
            keymeld_core::managed_socket::config::TimeoutConfig::default(),
        );

        let user_id = UserId::new_v7();
        let key_id = KeyId::new_v7();
        let user_sk = SecretKey::from_byte_array([0x44; 32]).unwrap();
        let (auth_sk, auth_pk) = SecureCrypto::derive_session_auth_keypair(
            &user_sk.secret_bytes(),
            "single_signer_auth",
        )
        .unwrap();

        // 1. Valid 32-byte ImportUserKeyCommand succeeds.
        let enc_priv =
            hex::encode(SecureCrypto::ecies_encrypt(&enclave_pk, &user_sk.secret_bytes()).unwrap());
        let import_outcome = handle_user_key_command(
            UserKeyCommand::ImportKey(ImportUserKeyCommand {
                user_id: user_id.clone(),
                key_id: key_id.clone(),
                encrypted_private_key: enc_priv,
                auth_pubkey: auth_pk.serialize().to_vec(),
            }),
            &store,
            &enclave_ctx,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(import_outcome, UserKeyOutcome::KeyImported(_)));

        let sign_approval = |enc_msg: &str, ts: u64| {
            let mut hasher = Sha256::new();
            hasher.update(enc_msg.as_bytes());
            hasher.update(key_id.to_string().as_bytes());
            hasher.update(ts.to_le_bytes());
            let hash: [u8; 32] = hasher.finalize().into();
            Secp256k1::new()
                .sign_ecdsa(Message::from_digest(hash), &auth_sk)
                .serialize_compact()
                .to_vec()
        };

        let make_sign_cmd =
            |enc_msg: String, enc_secret: String, ts: u64, sig_type: SignatureType| {
                let sig = sign_approval(&enc_msg, ts);
                SignSingleCommand {
                    user_id: user_id.clone(),
                    key_id: key_id.clone(),
                    encrypted_message: enc_msg,
                    encrypted_session_secret: enc_secret,
                    signature_type: sig_type,
                    approval_signature: sig,
                    approval_timestamp: ts,
                }
            };

        // 2. Approval timestamp boundaries: past -10s, exact -300s, and exact +30s all succeed
        // when checked within a single wall-clock second.
        loop {
            let t0 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let c_recent = make_sign_cmd("aa".into(), "bb".into(), t0 - 10, SignatureType::Ecdsa);
            let c_past = make_sign_cmd(
                "aa".into(),
                "bb".into(),
                t0 - MAX_APPROVAL_TIMESTAMP_AGE_SECS,
                SignatureType::Ecdsa,
            );
            let c_future = make_sign_cmd(
                "aa".into(),
                "bb".into(),
                t0 + MAX_APPROVAL_FUTURE_SKEW_SECS,
                SignatureType::Ecdsa,
            );
            let r_recent = validate_approval_signature(&c_recent, &auth_pk.serialize());
            let r_past = validate_approval_signature(&c_past, &auth_pk.serialize());
            let r_future = validate_approval_signature(&c_future, &auth_pk.serialize());
            let t1 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            if t0 == t1 {
                r_recent.unwrap();
                r_past.unwrap();
                r_future.unwrap();
                break;
            }
        }

        // 3. handle_sign_single signs 32-byte digests directly and SHA-256-hashes other lengths
        // for both SchnorrBip340 and Ecdsa.
        let session_secret = SessionSecret::new_random();
        let enc_session_secret = hex::encode(
            SecureCrypto::ecies_encrypt(&enclave_pk, session_secret.as_bytes()).unwrap(),
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let secp = Secp256k1::new();
        let user_pk = PublicKey::from_secret_key(&secp, &user_sk);
        let (xonly_pk, _) = user_pk.x_only_public_key();

        let digest_32 = [0x55u8; 32];
        let short_msg = b"not-32-bytes";
        let short_hash: [u8; 32] = Sha256::digest(short_msg).into();

        for (raw_msg, expected_digest) in [
            (digest_32.as_slice(), digest_32),
            (short_msg.as_slice(), short_hash),
        ] {
            let enc_msg = keymeld_core::validation::encrypt_session_data(
                &hex::encode(raw_msg),
                &session_secret.to_hex(),
            )
            .unwrap();

            // SchnorrBip340
            let cmd = make_sign_cmd(
                enc_msg.clone(),
                enc_session_secret.clone(),
                now,
                SignatureType::SchnorrBip340,
            );
            let UserKeyOutcome::SingleSignature(resp) =
                handle_sign_single(cmd, &store, &enclave_ctx).await.unwrap()
            else {
                panic!("expected SingleSignature");
            };
            let sig_bytes = keymeld_core::validation::decrypt_signature_with_secret(
                &resp.encrypted_signature,
                &session_secret.to_hex(),
            )
            .unwrap();
            let schnorr_sig =
                secp256k1::schnorr::Signature::from_byte_array(sig_bytes.try_into().unwrap());
            secp.verify_schnorr(&schnorr_sig, &expected_digest, &xonly_pk)
                .unwrap();

            // Ecdsa
            let cmd = make_sign_cmd(
                enc_msg,
                enc_session_secret.clone(),
                now,
                SignatureType::Ecdsa,
            );
            let UserKeyOutcome::SingleSignature(resp) =
                handle_sign_single(cmd, &store, &enclave_ctx).await.unwrap()
            else {
                panic!("expected SingleSignature");
            };
            let sig_bytes = keymeld_core::validation::decrypt_signature_with_secret(
                &resp.encrypted_signature,
                &session_secret.to_hex(),
            )
            .unwrap();
            let ecdsa_sig = EcdsaSignature::from_compact(&sig_bytes).unwrap();
            secp.verify_ecdsa(Message::from_digest(expected_digest), &ecdsa_sig, &user_pk)
                .unwrap();
        }
    }
}
