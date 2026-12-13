use crate::error::{CryptoError, SdkError};
use keymeld_core::{
    crypto::SecureCrypto,
    request_auth::{now_timestamp_secs, AuthKind, RequestAuth},
};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

/// Encrypt a registration envelope to an enclave's key.
fn seal_for_enclave(
    envelope: &keymeld_core::authorization::RegistrationEnvelope,
    enclave_public_key_hex: &str,
) -> Result<String, SdkError> {
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(envelope)?);
    Ok(hex::encode(SecureCrypto::ecies_encrypt_from_hex(
        enclave_public_key_hex,
        &plaintext,
    )?))
}

pub struct UserCredentials {
    private_key: SecretKey,
    public_key: PublicKey,
    auth_private_key: SecretKey,
    auth_public_key: PublicKey,
}

impl UserCredentials {
    /// Seal participant-signed escrow permissions and named secrets to an
    /// authenticated enclave key. Signing does not imply permission to export.
    #[cfg(feature = "escrow")]
    pub fn prepare_registration_with_escrow(
        &self,
        context: keymeld_core::authorization::RegistrationContext,
        enclave_public_key_hex: &str,
        escrow: keymeld_core::escrow::EscrowRegistration,
    ) -> Result<String, SdkError> {
        let envelope = keymeld_core::authorization::RegistrationEnvelope::with_escrow(
            context,
            &self.private_key_bytes(),
            escrow,
        )?;
        seal_for_enclave(&envelope, enclave_public_key_hex)
    }

    /// Prepare a context-bound key envelope. A slot owner can authorize it later,
    /// without exposing the slot credential to the participant preparing the key.
    pub fn prepare_registration(
        &self,
        context: keymeld_core::authorization::RegistrationContext,
        enclave_public_key_hex: &str,
    ) -> Result<String, SdkError> {
        let envelope = keymeld_core::authorization::RegistrationEnvelope::new(
            context,
            &self.private_key_bytes(),
        )?;
        seal_for_enclave(&envelope, enclave_public_key_hex)
    }

    /// Prepare a key deposit, before the session it will be registered into exists: every
    /// registration of a session whose manifest has a deposit scope. The context names the
    /// scope, and its `auth_pubkey` comes from [`Self::derive_session_auth_pubkey`] with the
    /// deposit session id.
    pub fn prepare_deposit_registration(
        &self,
        context: keymeld_core::authorization::RegistrationContext,
        enclave_public_key_hex: &str,
    ) -> Result<String, SdkError> {
        let envelope = keymeld_core::authorization::RegistrationEnvelope::deposit(
            context,
            &self.private_key_bytes(),
        )?;
        seal_for_enclave(&envelope, enclave_public_key_hex)
    }

    /// [`Self::prepare_deposit_registration`] with escrow permissions and named secrets, whose
    /// `EscrowContext` names the same deposit scope.
    #[cfg(feature = "escrow")]
    pub fn prepare_deposit_registration_with_escrow(
        &self,
        context: keymeld_core::authorization::RegistrationContext,
        enclave_public_key_hex: &str,
        escrow: keymeld_core::escrow::EscrowRegistration,
    ) -> Result<String, SdkError> {
        let envelope = keymeld_core::authorization::RegistrationEnvelope::deposit_with_escrow(
            context,
            &self.private_key_bytes(),
            escrow,
        )?;
        seal_for_enclave(&envelope, enclave_public_key_hex)
    }

    pub fn from_private_key(private_key: &[u8]) -> Result<Self, SdkError> {
        let private_key_array: [u8; 32] = private_key.try_into().map_err(|_| {
            SdkError::Crypto(CryptoError::InvalidKeyFormat(
                "Private key must be 32 bytes".to_string(),
            ))
        })?;

        let secp = Secp256k1::new();
        let private_key = SecretKey::from_byte_array(private_key_array)
            .map_err(|e| SdkError::Crypto(CryptoError::InvalidKeyFormat(e.to_string())))?;
        let public_key = PublicKey::from_secret_key(&secp, &private_key);

        let (auth_private_key, auth_public_key) =
            SecureCrypto::derive_session_auth_keypair(&private_key_array, "single_signer_auth")
                .map_err(|e| SdkError::Crypto(CryptoError::KeyDerivationFailed(e.to_string())))?;

        Ok(Self {
            private_key,
            public_key,
            auth_private_key,
            auth_public_key,
        })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.serialize().to_vec()
    }

    pub fn private_key_bytes(&self) -> [u8; 32] {
        self.private_key.secret_bytes()
    }

    /// Open an authenticated ECIES payload addressed to this participant.
    pub fn decrypt_ecies(
        &self,
        ciphertext: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, SdkError> {
        Ok(zeroize::Zeroizing::new(SecureCrypto::ecies_decrypt(
            &self.private_key,
            ciphertext,
        )?))
    }

    pub fn auth_public_key(&self) -> &PublicKey {
        &self.auth_public_key
    }

    pub fn auth_public_key_bytes(&self) -> Vec<u8> {
        self.auth_public_key.serialize().to_vec()
    }

    pub fn encrypt_private_key_for_enclave(
        &self,
        enclave_public_key_hex: &str,
    ) -> Result<String, SdkError> {
        let encrypted =
            SecureCrypto::ecies_encrypt_from_hex(enclave_public_key_hex, &self.private_key_bytes())
                .map_err(|e| SdkError::Crypto(CryptoError::EncryptionFailed(e.to_string())))?;
        Ok(hex::encode(encrypted))
    }

    /// The session auth key for a registration's `auth_pubkey`, derived from the session id its
    /// context names. A key deposit, sealed before its session exists, passes its deposit session
    /// id (`DepositScope::deposit_session_id`) here, as does every later signature by this key in
    /// the session it is registered into.
    pub fn derive_session_auth_pubkey(&self, keygen_session_id: &str) -> Result<Vec<u8>, SdkError> {
        let (_, auth_pubkey) =
            SecureCrypto::derive_session_auth_keypair(&self.private_key_bytes(), keygen_session_id)
                .map_err(|e| SdkError::Crypto(CryptoError::KeyDerivationFailed(e.to_string())))?;
        Ok(auth_pubkey.serialize().to_vec())
    }

    /// Authenticate a request in a signing session with the session auth key derived from
    /// `keygen_session_id`: the keygen session's id, or its deposit session id when this key was
    /// registered as a deposit.
    pub fn sign_for_session(
        &self,
        signing_session_id: &str,
        user_id: &str,
        keygen_session_id: &str,
    ) -> Result<String, SdkError> {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| SdkError::Crypto(CryptoError::RandomGenerationFailed(e.to_string())))?;

        let (auth_private_key, _) = SecureCrypto::derive_session_auth_keypair(
            &self.private_key_bytes(),
            keygen_session_id,
        )?;
        Ok(RequestAuth::sign(
            AuthKind::User,
            signing_session_id,
            user_id,
            &auth_private_key,
            now_timestamp_secs()?,
            nonce,
        )
        .to_header())
    }

    pub fn sign_user_request(&self, scope_id: &str, user_id: &str) -> Result<String, SdkError> {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| SdkError::Crypto(CryptoError::RandomGenerationFailed(e.to_string())))?;
        Ok(RequestAuth::sign(
            AuthKind::User,
            scope_id,
            user_id,
            &self.auth_private_key,
            now_timestamp_secs()?,
            nonce,
        )
        .to_header())
    }

    pub fn sign_approval(
        &self,
        encrypted_message: &str,
        key_id: &str,
        timestamp: u64,
    ) -> Result<Vec<u8>, SdkError> {
        let mut hasher = Sha256::new();
        hasher.update(encrypted_message.as_bytes());
        hasher.update(key_id.as_bytes());
        hasher.update(timestamp.to_le_bytes());
        let hash = hasher.finalize();

        let secp = Secp256k1::signing_only();
        let message = secp256k1::Message::from_digest(hash.into());
        let signature = secp.sign_ecdsa(message, &self.auth_private_key);

        Ok(signature.serialize_compact().to_vec())
    }
}

impl std::fmt::Debug for UserCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredentials")
            .field("public_key", &hex::encode(self.public_key.serialize()))
            .field(
                "auth_public_key",
                &hex::encode(self.auth_public_key.serialize()),
            )
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecies_release_requires_the_authorized_recipient() {
        let recipient = UserCredentials::from_private_key(&[7; 32]).unwrap();
        let other = UserCredentials::from_private_key(&[8; 32]).unwrap();
        let ciphertext = SecureCrypto::ecies_encrypt_from_hex(
            &hex::encode(recipient.public_key_bytes()),
            b"authorized secret release",
        )
        .unwrap();
        assert_eq!(
            recipient.decrypt_ecies(&ciphertext).unwrap().as_slice(),
            b"authorized secret release"
        );
        assert!(other.decrypt_ecies(&ciphertext).is_err());
    }

    #[test]
    fn test_from_private_key() {
        let private_key = [0x42u8; 32];
        let creds = UserCredentials::from_private_key(&private_key).unwrap();
        assert_eq!(creds.public_key_bytes().len(), 33);
        assert_eq!(creds.auth_public_key_bytes().len(), 33);
        assert_eq!(creds.private_key_bytes(), private_key);
    }

    #[test]
    fn test_invalid_private_key_length() {
        let private_key = [0x42u8; 16];
        let result = UserCredentials::from_private_key(&private_key);
        assert!(result.is_err());
    }

    #[test]
    fn test_user_signature() {
        let private_key = [0x42u8; 32];
        let creds = UserCredentials::from_private_key(&private_key).unwrap();

        let signature = creds.sign_user_request("key-123", "user-456").unwrap();

        let parts: Vec<&str> = signature.split(':').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "v1");
        assert_eq!(parts[2].len(), 32);
        assert_eq!(parts[3].len(), 128);
    }

    #[test]
    fn test_approval_signature() {
        let private_key = [0x42u8; 32];
        let creds = UserCredentials::from_private_key(&private_key).unwrap();

        let signature = creds
            .sign_approval("encrypted_msg", "key-123", 1234567890)
            .unwrap();
        assert_eq!(signature.len(), 64);
    }

    #[test]
    fn test_deterministic_derivation() {
        let private_key = [0x42u8; 32];
        let creds1 = UserCredentials::from_private_key(&private_key).unwrap();
        let creds2 = UserCredentials::from_private_key(&private_key).unwrap();

        assert_eq!(creds1.public_key_bytes(), creds2.public_key_bytes());
        assert_eq!(
            creds1.auth_public_key_bytes(),
            creds2.auth_public_key_bytes()
        );
    }

    #[test]
    fn test_session_auth_pubkey() {
        let private_key = [0x42u8; 32];
        let creds = UserCredentials::from_private_key(&private_key).unwrap();

        let auth_pubkey = creds
            .derive_session_auth_pubkey("keygen-session-123")
            .unwrap();
        assert_eq!(auth_pubkey.len(), 33);

        let auth_pubkey2 = creds
            .derive_session_auth_pubkey("keygen-session-123")
            .unwrap();
        assert_eq!(auth_pubkey, auth_pubkey2);

        let auth_pubkey3 = creds
            .derive_session_auth_pubkey("keygen-session-456")
            .unwrap();
        assert_ne!(auth_pubkey, auth_pubkey3);
    }

    #[test]
    fn test_sign_for_session() {
        let private_key = [0x42u8; 32];
        let creds = UserCredentials::from_private_key(&private_key).unwrap();

        let signature = creds
            .sign_for_session("signing-123", "user-456", "keygen-789")
            .unwrap();

        let parts: Vec<&str> = signature.split(':').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "v1");
        assert_eq!(parts[2].len(), 32);
        assert_eq!(parts[3].len(), 128);
    }

    fn registration_context(
        creds: &UserCredentials,
        session_id: keymeld_core::SessionId,
    ) -> keymeld_core::authorization::RegistrationContext {
        let auth_pubkey = creds
            .derive_session_auth_pubkey(&session_id.to_string())
            .unwrap();
        keymeld_core::authorization::RegistrationContext {
            keygen_session_id: session_id,
            manifest_hash: vec![0xAB; 32],
            user_id: keymeld_core::UserId::new_v7(),
            enclave_id: keymeld_core::EnclaveId::from(1),
            enclave_key_epoch: 1,
            public_key: creds.public_key_bytes(),
            auth_pubkey,
            require_signing_approval: false,
        }
    }

    #[test]
    fn prepare_deposit_registration_roundtrips_for_enclave() {
        let creds = UserCredentials::from_private_key(&[0x33u8; 32]).unwrap();
        let (enclave_sk, enclave_pk) = SecureCrypto::generate_enclave_keypair().unwrap();
        let enclave_pk_hex = hex::encode(enclave_pk.serialize());
        let ctx = registration_context(&creds, keymeld_core::SessionId::new_v7());

        let sealed_hex = creds
            .prepare_deposit_registration(ctx.clone(), &enclave_pk_hex)
            .unwrap();
        let plaintext =
            SecureCrypto::ecies_decrypt(&enclave_sk, &hex::decode(&sealed_hex).unwrap()).unwrap();
        let envelope: keymeld_core::authorization::RegistrationEnvelope =
            serde_json::from_slice(&plaintext).unwrap();

        assert!(envelope.deposit);
        assert!(envelope.escrow.is_none());
        assert_eq!(envelope.context, ctx);
        assert_eq!(envelope.private_key, creds.private_key_bytes().to_vec());
    }

    #[cfg(feature = "escrow")]
    #[test]
    fn prepare_registration_and_deposit_with_escrow_roundtrip_for_enclave() {
        use keymeld_core::escrow::{
            Action, ActionGrant, ApplicationContext, Condition, EscrowContext, EscrowPolicy,
            EscrowRegistration, Permission, PreparationPolicy, PublicKeyBytes, Recipient,
            Repetition, SignedEscrowPolicy, SCHEMA_VERSION,
        };
        use std::collections::BTreeMap;

        let creds = UserCredentials::from_private_key(&[0x44u8; 32]).unwrap();
        let (enclave_sk, enclave_pk) = SecureCrypto::generate_enclave_keypair().unwrap();
        let enclave_pk_hex = hex::encode(enclave_pk.serialize());
        let session_id = keymeld_core::SessionId::new_v7();
        let ctx = registration_context(&creds, session_id.clone());

        let make_escrow = || {
            let pk = PublicKeyBytes::new(&creds.public_key_bytes()).unwrap();
            let policy = EscrowPolicy {
                schema_version: SCHEMA_VERSION,
                context: EscrowContext {
                    keygen_session_id: session_id.clone(),
                    user_id: ctx.user_id.clone(),
                    escrow_id: uuid::Uuid::now_v7(),
                    manifest_digest: [0xAB; 32],
                    application: ApplicationContext::commit("test_app".into(), 1, b"spec").unwrap(),
                },
                participant_public_key: pk.clone(),
                verifier: None,
                secrets: BTreeMap::new(),
                grants: BTreeMap::from([(
                    "release_key".to_string(),
                    ActionGrant {
                        preparation: PreparationPolicy::Single,
                        repetition: Repetition::Once,
                        unbound: false,
                        condition: Condition::Unconditional,
                        operation: Permission::Exact {
                            action: Action::ReleaseSigningKey {
                                public_key: pk.clone(),
                                recipient: Recipient {
                                    encryption_public_key: pk,
                                },
                            },
                        },
                    },
                )]),
            };
            let signed = SignedEscrowPolicy::sign(policy, &creds.private_key_bytes()).unwrap();
            EscrowRegistration {
                policy: signed,
                secrets: BTreeMap::new(),
            }
        };

        let sealed_reg = creds
            .prepare_registration_with_escrow(ctx.clone(), &enclave_pk_hex, make_escrow())
            .unwrap();
        let plain_reg =
            SecureCrypto::ecies_decrypt(&enclave_sk, &hex::decode(&sealed_reg).unwrap()).unwrap();
        let env_reg: keymeld_core::authorization::RegistrationEnvelope =
            serde_json::from_slice(&plain_reg).unwrap();
        assert!(!env_reg.deposit);
        assert!(env_reg.escrow.is_some());
        assert_eq!(env_reg.context, ctx);

        let sealed_dep = creds
            .prepare_deposit_registration_with_escrow(ctx.clone(), &enclave_pk_hex, make_escrow())
            .unwrap();
        let plain_dep =
            SecureCrypto::ecies_decrypt(&enclave_sk, &hex::decode(&sealed_dep).unwrap()).unwrap();
        let env_dep: keymeld_core::authorization::RegistrationEnvelope =
            serde_json::from_slice(&plain_dep).unwrap();
        assert!(env_dep.deposit);
        assert!(env_dep.escrow.is_some());
        assert_eq!(env_dep.context, ctx);
    }
}
