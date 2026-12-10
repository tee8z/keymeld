//! Pure data structures and parameter types for gateway database operations.
//! Contains no SQL queries or `sole-writer` plumbing.

use crate::session::SessionKind;
use keymeld_core::identifiers::{EnclaveId, KeyId, SessionId, UserId};
use sqlx::FromRow;
use time::OffsetDateTime;

pub struct DbUtils;

impl DbUtils {
    pub fn current_timestamp() -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }
}

pub struct StoreUserKeyParams<'a> {
    pub user_id: &'a UserId,
    pub key_id: &'a KeyId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: u64,
    pub encrypted_private_key: &'a [u8],
    pub auth_pubkey: &'a [u8],
    pub origin_keygen_session_id: Option<&'a SessionId>,
}

pub(crate) struct StoreUserKeyOwned {
    pub user_id: UserId,
    pub key_id: KeyId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: u64,
    pub encrypted_private_key: Vec<u8>,
    pub auth_pubkey: Vec<u8>,
    pub origin_keygen_session_id: Option<SessionId>,
}

impl From<StoreUserKeyParams<'_>> for StoreUserKeyOwned {
    fn from(params: StoreUserKeyParams<'_>) -> Self {
        Self {
            user_id: params.user_id.clone(),
            key_id: params.key_id.clone(),
            enclave_id: params.enclave_id,
            enclave_key_epoch: params.enclave_key_epoch,
            encrypted_private_key: params.encrypted_private_key.to_vec(),
            auth_pubkey: params.auth_pubkey.to_vec(),
            origin_keygen_session_id: params.origin_keygen_session_id.cloned(),
        }
    }
}

pub struct CreateSingleSigningParams<'a> {
    pub signing_session_id: &'a SessionId,
    pub user_key_id: i64,
    pub encrypted_message: &'a [u8],
    pub encrypted_session_secret: &'a [u8],
    pub signature_type: &'a str,
    pub approval_signature: &'a [u8],
    pub approval_timestamp: i64,
    pub expires_at: i64,
}

pub(crate) struct CreateSingleSigningOwned {
    pub signing_session_id: SessionId,
    pub user_key_id: i64,
    pub encrypted_message: Vec<u8>,
    pub encrypted_session_secret: Vec<u8>,
    pub signature_type: String,
    pub approval_signature: Vec<u8>,
    pub approval_timestamp: i64,
    pub expires_at: i64,
}

impl From<CreateSingleSigningParams<'_>> for CreateSingleSigningOwned {
    fn from(params: CreateSingleSigningParams<'_>) -> Self {
        Self {
            signing_session_id: params.signing_session_id.clone(),
            user_key_id: params.user_key_id,
            encrypted_message: params.encrypted_message.to_vec(),
            encrypted_session_secret: params.encrypted_session_secret.to_vec(),
            signature_type: params.signature_type.to_string(),
            approval_signature: params.approval_signature.to_vec(),
            approval_timestamp: params.approval_timestamp,
            expires_at: params.expires_at,
        }
    }
}

pub struct CreatePendingKeyImportParams<'a> {
    pub key_id: &'a KeyId,
    pub user_id: &'a UserId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: u64,
    pub encrypted_private_key: &'a [u8],
    pub auth_pubkey: &'a [u8],
    pub expires_at: i64,
}

pub(crate) struct CreatePendingKeyImportOwned {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: u64,
    pub encrypted_private_key: Vec<u8>,
    pub auth_pubkey: Vec<u8>,
    pub expires_at: i64,
}

impl From<CreatePendingKeyImportParams<'_>> for CreatePendingKeyImportOwned {
    fn from(params: CreatePendingKeyImportParams<'_>) -> Self {
        Self {
            key_id: params.key_id.clone(),
            user_id: params.user_id.clone(),
            enclave_id: params.enclave_id,
            enclave_key_epoch: params.enclave_key_epoch,
            encrypted_private_key: params.encrypted_private_key.to_vec(),
            auth_pubkey: params.auth_pubkey.to_vec(),
            expires_at: params.expires_at,
        }
    }
}

#[derive(Clone)]
pub(crate) struct UpdateEnclaveHealthOwned {
    pub enclave_id: u32,
    pub is_healthy: bool,
    pub public_key: Option<String>,
    pub cache_duration_secs: i64,
    pub attestation_document: Option<String>,
    pub key_epoch: Option<i64>,
    pub key_generation_time: Option<i64>,
    pub startup_time: Option<i64>,
    pub active_sessions: Option<i32>,
}

pub(crate) struct ReserveKeySlotOwned {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: u64,
    pub expires_at: i64,
    pub auth_pubkey: Vec<u8>,
}

pub(crate) struct CreatePendingKeyStoreOwned {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub keygen_session_id: SessionId,
    pub enclave_id: EnclaveId,
    pub expires_at: i64,
    pub authorization: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct ReservedKeySlot {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: i64,
    pub reserved_at: i64,
    pub expires_at: i64,
    pub auth_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, FromRow)]
pub struct UserKey {
    pub id: i64,
    pub user_id: UserId,
    pub key_id: KeyId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: i64,
    pub encrypted_private_key: Vec<u8>,
    pub auth_pubkey: Vec<u8>,
    pub origin_keygen_session_id: Option<SessionId>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, FromRow)]
pub struct SingleSigningSession {
    pub signing_session_id: SessionId,
    pub user_key_id: i64,
    pub status_name: String,
    pub encrypted_message: Option<Vec<u8>>,
    pub encrypted_session_secret: Option<Vec<u8>>,
    pub encrypted_signature: Option<String>,
    pub signature_type: String,
    /// Approval signature: Sign(auth_privkey, SHA256(message_hash || key_id || approval_timestamp))
    pub approval_signature: Vec<u8>,
    /// Timestamp used in approval signature (enclave checks freshness)
    pub approval_timestamp: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub completed_at: Option<i64>,
    pub expires_at: i64,
    pub error_message: Option<String>,
    pub processing_started_at: Option<i64>,
    pub last_processing_attempt: Option<i64>,
    pub retry_count: i64,
    // Joined from user_keys
    pub user_id: UserId,
    pub key_id: KeyId,
    pub enclave_id: EnclaveId,
    pub auth_pubkey: Vec<u8>,
}

#[derive(Clone, FromRow)]
pub struct ProcessableSessionRecord {
    pub session_id: SessionId,
    pub session_kind: SessionKind,
}

/// Row for restorable keygen session queries
#[derive(Clone, FromRow)]
pub struct RestorableKeygenSessionRow {
    pub keygen_session_id: SessionId,
    pub status: String,
}

#[derive(Debug, Clone, FromRow)]
pub struct EnclaveMasterKeyRecord {
    pub kms_encrypted_dek: Vec<u8>,
    pub encrypted_private_key: Vec<u8>,
    pub kms_key_id: String,
    pub key_epoch: i64,
}

#[derive(Debug, Clone, serde::Serialize, FromRow)]
pub struct EnclaveHealthInfo {
    pub enclave_id: i32,
    pub public_key: String,
    pub cached_at: i64,
    pub expires_at: i64,
    pub is_healthy: bool,
    pub attestation_document: String,
    pub key_epoch: i64,
    pub key_generation_time: i64,
    pub startup_time: i64,
    pub active_sessions: i32,
}

#[derive(Debug, Default)]
pub struct DatabaseStats {
    pub total_sessions: i64,
    pub active_sessions: i64,
    pub total_keygen_sessions: i64,
    pub total_signing_sessions: i64,
    pub active_keygen_sessions: i64,
    pub active_signing_sessions: i64,
    pub total_participants: i64,
    pub database_size_bytes: Option<u64>,
}

/// Pending import of an external private key into the system.
/// The user provides their own private key (encrypted to the enclave).
#[derive(Debug, Clone, FromRow)]
pub struct PendingKeyImport {
    pub id: i64,
    pub key_id: KeyId,
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: i64,
    pub encrypted_private_key: Vec<u8>,
    pub auth_pubkey: Vec<u8>,
    pub status_name: String,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub processing_started_at: Option<i64>,
    pub last_processing_attempt: Option<i64>,
    pub retry_count: i64,
    pub expires_at: i64,
}

/// Pending storage of a key that was generated via MuSig2 keygen.
/// The key already exists in the enclave from keygen; this promotes it to a stored user key
/// for single-signer use.
#[derive(Debug, Clone, FromRow)]
pub struct PendingKeyStore {
    pub authorization: String,
    pub id: i64,
    pub key_id: KeyId,
    pub user_id: UserId,
    pub keygen_session_id: SessionId,
    pub enclave_id: EnclaveId,
    pub status_name: String,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub processing_started_at: Option<i64>,
    pub last_processing_attempt: Option<i64>,
    pub retry_count: i64,
    pub expires_at: i64,
}

/// Combined status for key operations (import or store from keygen)
#[derive(Debug, Clone, FromRow)]
pub struct KeyOperationStatus {
    pub enclave_id: EnclaveId,
    pub key_id: KeyId,
    pub user_id: UserId,
    pub status: String,
    pub error_message: Option<String>,
    pub created_at: i64,
    /// Credential that authenticates status polling: the stored or imported
    /// key's auth key, or the participant's for a pending keygen store.
    pub auth_pubkey: Option<Vec<u8>>,
}
