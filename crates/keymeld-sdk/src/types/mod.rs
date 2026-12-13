use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

#[cfg(feature = "openapi")]
use utoipa::ToSchema;

// Re-export core types that are part of the API
pub use keymeld_core::authorization::{
    DepositScope, EnclaveRecipientAuthorization, ParticipantApproval, ParticipantRoster,
    RegistrationAuthorization, RegistrationContext, RegistrationEnvelope,
    SessionAuthorizationManifest, SignedRoster, SignedSessionManifest, SigningAuthorization,
    MAX_DEPOSIT_EVIDENCE_BYTES,
};
pub use keymeld_core::identifiers::{EnclaveId, KeyId, SessionId, UserId};
pub use keymeld_core::protocol::{
    AdaptorConfig, AdaptorHint, AdaptorSignatureResult, AdaptorType, EnclaveBatchItem,
    EnclaveBatchResult, KeygenStatusKind, ParticipantRegistrationData, SignatureType,
    SigningStatusKind, TaprootTweak, UserKeyInfo,
};
pub use keymeld_core::AggregatePublicKey;

pub const MAX_SUBSET_DEFINITIONS: usize = 200;
pub const MAX_BATCH_SIZE: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct SubsetDefinition {
    pub subset_id: Uuid,
    pub participants: Vec<UserId>,
}

impl SubsetDefinition {
    pub fn new(participants: Vec<UserId>) -> Self {
        Self {
            subset_id: Uuid::now_v7(),
            participants,
        }
    }

    pub fn with_id(subset_id: Uuid, participants: Vec<UserId>) -> Self {
        Self {
            subset_id,
            participants,
        }
    }

    pub fn id(&self) -> Uuid {
        self.subset_id
    }
}

/// The SDK type mirrors the protocol type; a session manifest carries the
/// protocol form, so callers building one directly can convert without
/// restating the fields.
impl From<SubsetDefinition> for keymeld_core::protocol::SubsetDefinition {
    fn from(value: SubsetDefinition) -> Self {
        Self {
            subset_id: value.subset_id,
            participants: value.participants,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ReserveKeygenSessionRequest {
    pub authorization_manifest: SignedSessionManifest,
    pub keygen_session_id: SessionId,
    pub coordinator_user_id: UserId,
    pub expected_participants: Vec<UserId>,
    pub timeout_secs: u64,
    pub max_signing_sessions: Option<u32>,
    #[serde(default)]
    pub encrypted_taproot_tweak: String,
    #[serde(default)]
    pub subset_definitions: Vec<SubsetDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ReserveKeygenSessionResponse {
    pub user_enclave_assignments: BTreeMap<UserId, EnclaveId>,
    pub keygen_session_id: SessionId,
    pub coordinator_enclave_id: EnclaveId,
    pub coordinator_public_key: String,
    pub coordinator_key_epoch: u64,
    pub expected_participants: usize,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct InitializeKeygenSessionRequest {
    pub recipient_authorization: keymeld_core::authorization::EnclaveRecipientAuthorization,
    pub authorization_signature: Vec<u8>,
    pub coordinator_pubkey: Vec<u8>,
    pub session_public_key: Vec<u8>,
    pub encrypted_session_secret: String,
    pub encrypted_session_data: String,
    pub enclave_key_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct InitializeKeygenSessionResponse {
    pub keygen_session_id: SessionId,
    pub status: KeygenStatusKind,
    pub session_secret: String,
    pub session_public_key: Vec<u8>,
}

impl InitializeKeygenSessionRequest {
    fn authorization_payload(&self, session_id: &SessionId) -> impl Serialize + '_ {
        // Serialize a typed tuple, excluding only the signature itself.
        (
            session_id.clone(),
            &self.coordinator_pubkey,
            &self.session_public_key,
            &self.encrypted_session_secret,
            &self.encrypted_session_data,
            self.enclave_key_epoch,
            &self.recipient_authorization,
        )
    }

    pub fn sign_authorization(
        &mut self,
        session_id: &SessionId,
        secret: &[u8; 32],
    ) -> Result<(), keymeld_core::KeyMeldError> {
        let signature = keymeld_core::authorization::sign_authorization(
            secret,
            "initialize-session",
            &self.authorization_payload(session_id),
        )?;
        self.authorization_signature = signature;
        Ok(())
    }

    pub fn verify_authorization(
        &self,
        session_id: &SessionId,
        public_key: &[u8],
    ) -> Result<(), keymeld_core::KeyMeldError> {
        keymeld_core::authorization::verify_authorization(
            public_key,
            "initialize-session",
            &self.authorization_payload(session_id),
            &self.authorization_signature,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RegisterKeygenParticipantRequest {
    pub registration_authorization: RegistrationAuthorization,
    pub keygen_session_id: SessionId,
    pub user_id: UserId,
    pub encrypted_private_key: String,
    pub public_key: Vec<u8>,
    pub encrypted_session_data: String,
    pub enclave_public_key: String,
    #[serde(default)]
    pub enclave_key_epoch: u64,
    #[serde(default)]
    pub require_signing_approval: bool,
    pub auth_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct RegisterKeygenParticipantResponse {
    pub keygen_session_id: SessionId,
    pub user_id: UserId,
    pub status: KeygenStatusKind,
    pub participants_registered: usize,
    pub expected_participants: usize,
    pub signer_index: usize,
    pub assigned_enclave_id: EnclaveId,
    #[serde(default)]
    pub require_signing_approval: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct KeygenSessionStatusResponse {
    pub recipient_authorization: keymeld_core::authorization::EnclaveRecipientAuthorization,
    pub authorization_manifest: SignedSessionManifest,
    pub encrypted_roster: Option<String>,
    pub keygen_session_id: SessionId,
    pub status: KeygenStatusKind,
    pub expected_participants: usize,
    pub registered_participants: usize,
    pub aggregate_public_key: Option<AggregatePublicKey>,
    pub expires_at: u64,
    #[serde(default)]
    pub encrypted_subset_aggregates: BTreeMap<Uuid, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct AvailableUserSlot {
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub signer_index: usize,
    pub claimed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct GetAvailableSlotsResponse {
    pub session_id: SessionId,
    pub available_slots: Vec<AvailableUserSlot>,
    pub total_slots: usize,
    pub claimed_slots: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct CreateSigningSessionRequest {
    pub signing_authorization: SigningAuthorization,
    pub signing_session_id: SessionId,
    pub keygen_session_id: SessionId,
    pub timeout_secs: u64,
    pub batch_items: Vec<SigningBatchItem>,
}

/// The exact authorized batch submitted to the signing enclaves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningReceipt {
    pub keygen_session_id: SessionId,
    pub signing_session_id: SessionId,
    pub batch_items: Vec<keymeld_core::protocol::EnclaveBatchItem>,
    pub signing_authorization: SigningAuthorization,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct CreateSigningSessionResponse {
    pub signing_session_id: SessionId,
    pub keygen_session_id: SessionId,
    pub status: SigningStatusKind,
    pub participants_count: usize,
    pub expires_at: u64,
}

impl CreateSigningSessionRequest {
    pub fn enclave_batch_items(&self) -> Vec<keymeld_core::protocol::EnclaveBatchItem> {
        self.batch_items
            .iter()
            .map(SigningBatchItem::to_enclave_batch_item)
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct SigningSessionStatusResponse {
    pub batch_items: Vec<SigningBatchItem>,
    pub signing_session_id: SessionId,
    pub keygen_session_id: SessionId,
    pub status: SigningStatusKind,
    pub participants_registered: usize,
    pub expected_participants: usize,
    pub expires_at: u64,
    #[serde(default)]
    pub participants_requiring_approval: Vec<UserId>,
    #[serde(default)]
    pub approved_participants: Vec<UserId>,
    #[serde(default)]
    pub batch_results: Vec<BatchItemResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SigningMode {
    Regular {
        encrypted_message: String,
    },
    Adaptor {
        encrypted_message: String,
        encrypted_adaptor_configs: String,
    },
}

impl SigningMode {
    pub fn encrypted_message(&self) -> &str {
        match self {
            SigningMode::Regular { encrypted_message } => encrypted_message,
            SigningMode::Adaptor {
                encrypted_message, ..
            } => encrypted_message,
        }
    }

    pub fn encrypted_adaptor_configs(&self) -> Option<&str> {
        match self {
            SigningMode::Regular { .. } => None,
            SigningMode::Adaptor {
                encrypted_adaptor_configs,
                ..
            } => Some(encrypted_adaptor_configs),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct SigningBatchItem {
    pub batch_item_id: Uuid,
    pub message_hash: Vec<u8>,
    pub signing_mode: SigningMode,
    pub encrypted_taproot_tweak: String,
    #[serde(default)]
    pub subset_id: Option<Uuid>,
}

impl SigningBatchItem {
    pub fn to_enclave_batch_item(&self) -> keymeld_core::protocol::EnclaveBatchItem {
        keymeld_core::protocol::EnclaveBatchItem {
            batch_item_id: self.batch_item_id,
            encrypted_message: self.signing_mode.encrypted_message().to_owned(),
            encrypted_adaptor_configs: self
                .signing_mode
                .encrypted_adaptor_configs()
                .map(str::to_owned),
            encrypted_taproot_tweak: self.encrypted_taproot_tweak.clone(),
            subset_id: self.subset_id,
        }
    }
}

impl SigningBatchItem {
    pub fn new(
        message_hash: Vec<u8>,
        encrypted_taproot_tweak: String,
        signing_mode: SigningMode,
    ) -> Self {
        Self {
            batch_item_id: Uuid::now_v7(),
            message_hash,
            signing_mode,
            encrypted_taproot_tweak,
            subset_id: None,
        }
    }

    pub fn with_subset(mut self, subset_id: Uuid) -> Self {
        self.subset_id = Some(subset_id);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct BatchItemResult {
    pub batch_item_id: Uuid,
    pub signature: Option<String>,
    pub adaptor_signatures: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct BatchItemApproval {
    pub batch_item_id: Uuid,
    pub signature: Vec<u8>,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ReserveKeySlotRequest {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub auth_pubkey: Vec<u8>,
}

impl ReserveKeySlotRequest {
    pub fn auth_scope(&self) -> Result<String, keymeld_core::KeyMeldError> {
        Ok(hex::encode(
            keymeld_core::authorization::authorization_digest("reserve-user-key", self)?,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ReserveKeySlotResponse {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub enclave_public_key: String,
    pub enclave_key_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ImportUserKeyRequest {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub encrypted_private_key: String,
    pub auth_pubkey: Vec<u8>,
    pub enclave_public_key: String,
}

impl ImportUserKeyRequest {
    pub fn auth_scope(&self) -> Result<String, keymeld_core::KeyMeldError> {
        Ok(hex::encode(
            keymeld_core::authorization::authorization_digest("import-user-key", self)?,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ImportUserKeyResponse {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ListUserKeysResponse {
    pub user_id: UserId,
    pub keys: Vec<UserKeyInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct DeleteUserKeyResponse {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct KeyStatusResponse {
    pub enclave_id: EnclaveId,
    pub key_id: KeyId,
    pub user_id: UserId,
    pub status: String,
    pub error_message: Option<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct StoreKeyFromKeygenRequest {
    pub key_id: KeyId,
}

impl StoreKeyFromKeygenRequest {
    pub fn auth_scope(
        &self,
        user_id: &UserId,
        session_id: &SessionId,
    ) -> Result<String, keymeld_core::KeyMeldError> {
        Ok(hex::encode(
            keymeld_core::authorization::authorization_digest(
                "store-key-from-keygen",
                &(user_id, session_id, &self.key_id),
            )?,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct StoreKeyFromKeygenResponse {
    pub key_id: KeyId,
    pub user_id: UserId,
    pub keygen_session_id: SessionId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct SignSingleRequest {
    pub user_id: UserId,
    pub key_id: KeyId,
    pub encrypted_message: String,
    pub signature_type: SignatureType,
    pub encrypted_session_secret: String,
    pub approval_signature: Vec<u8>,
    pub approval_timestamp: u64,
}

impl SignSingleRequest {
    pub fn auth_scope(&self) -> Result<String, keymeld_core::KeyMeldError> {
        Ok(hex::encode(
            keymeld_core::authorization::authorization_digest("sign-single", self)?,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct SignSingleResponse {
    pub signing_session_id: SessionId,
    pub user_id: UserId,
    pub key_id: KeyId,
    pub status: SingleSigningStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SingleSigningStatus {
    Pending,
    Processing,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct SingleSigningStatusResponse {
    pub signing_session_id: SessionId,
    pub user_id: UserId,
    pub key_id: KeyId,
    pub status: SingleSigningStatus,
    pub encrypted_signature: Option<String>,
    pub signature_type: Option<SignatureType>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct EnclaveAssignmentResponse {
    pub user_id: UserId,
    pub enclave_id: EnclaveId,
    pub enclave_public_key: String,
    pub enclave_cid: u32,
    pub enclave_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct EnclavePublicKeyResponse {
    pub enclave_id: u32,
    pub public_key: String,
    pub attestation_document: String,
    pub pcr_measurements: HashMap<String, String>,
    pub timestamp: u64,
    pub healthy: bool,
    pub key_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct EnclaveHealthResponse {
    pub enclave_id: EnclaveId,
    pub healthy: bool,
    pub public_key: String,
    pub attestation_document: String,
    // Session counts and uptime are operator details. They stay on the operator
    // pages and in metrics; older gateways that still send them are accepted.
    pub key_epoch: u64,
    pub key_generation_time: u64,
    pub last_health_check: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ListEnclavesResponse {
    pub enclaves: Vec<EnclaveHealthResponse>,
    pub total_enclaves: u32,
    pub healthy_enclaves: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct HealthCheckResponse {
    pub status: String,
    pub version: String,
    pub active_sessions: u32,
    pub healthy_enclaves: u32,
    pub total_enclaves: u32,
    pub database_stats: Option<DatabaseStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct DatabaseStats {
    pub total_sessions: i64,
    pub active_sessions: i64,
    pub total_participants: i64,
    pub database_size_bytes: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ApiVersionResponse {
    pub service: String,
    pub version: String,
    pub api_version: String,
    pub features: ApiFeatures,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ApiFeatures {
    pub service_participation: bool,
    pub user_authentication: bool,
    pub enclave_isolation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub struct ErrorResponse {
    pub error_code: String,
    pub message: String,
    pub details: Option<serde_json::Value>,
    pub retryable: bool,
}

pub fn validate_reserve_keygen_session_request(
    request: &ReserveKeygenSessionRequest,
) -> Result<(), keymeld_core::KeyMeldError> {
    request.authorization_manifest.verify()?;
    let manifest = &request.authorization_manifest.manifest;
    let participants: std::collections::BTreeSet<_> =
        request.expected_participants.iter().collect();
    let verifiers: std::collections::BTreeSet<_> = manifest.participant_verifiers.keys().collect();
    if participants.len() != request.expected_participants.len()
        || participants != verifiers
        || request.keygen_session_id != manifest.keygen_session_id
        || request.coordinator_user_id != manifest.coordinator_user_id
        || request.timeout_secs != manifest.timeout_secs
        || request.max_signing_sessions != manifest.max_signing_sessions
        || request.encrypted_taproot_tweak != manifest.encrypted_taproot_tweak
        || serde_json::to_value(&request.subset_definitions)
            .map_err(|e| keymeld_core::KeyMeldError::SerializationError(e.to_string()))?
            != serde_json::to_value(&manifest.subset_definitions)
                .map_err(|e| keymeld_core::KeyMeldError::SerializationError(e.to_string()))?
    {
        return Err(keymeld_core::KeyMeldError::ValidationError(
            "Reservation does not match its signed authorization manifest".into(),
        ));
    }
    keymeld_core::validation::Validator::validate_vec_length(
        &request.expected_participants,
        Some(1),
        Some(1000),
        "Expected participants",
    )?;
    keymeld_core::validation::Validator::validate_timeout_range(Some(request.timeout_secs))?;
    validate_subset_definitions(&request.subset_definitions, &request.expected_participants)?;
    Ok(())
}

pub fn validate_subset_definitions(
    subset_definitions: &[SubsetDefinition],
    expected_participants: &[UserId],
) -> Result<(), keymeld_core::KeyMeldError> {
    use std::collections::HashSet;

    // Check max subset count
    if subset_definitions.len() > MAX_SUBSET_DEFINITIONS {
        return Err(keymeld_core::KeyMeldError::ValidationError(format!(
            "Too many subset definitions: {} exceeds maximum of {}",
            subset_definitions.len(),
            MAX_SUBSET_DEFINITIONS
        )));
    }

    let expected_set: HashSet<_> = expected_participants.iter().collect();
    let mut seen_subset_ids = HashSet::new();

    for subset in subset_definitions {
        // Check for duplicate subset IDs
        if !seen_subset_ids.insert(subset.subset_id) {
            return Err(keymeld_core::KeyMeldError::ValidationError(format!(
                "Duplicate subset_id: {}",
                subset.subset_id
            )));
        }

        // Check subset has at least 2 participants
        if subset.participants.len() < 2 {
            return Err(keymeld_core::KeyMeldError::ValidationError(format!(
                "Subset {} must have at least 2 participants, got {}",
                subset.subset_id,
                subset.participants.len()
            )));
        }

        // Check all participants in subset are in expected_participants
        for user_id in &subset.participants {
            if !expected_set.contains(user_id) {
                return Err(keymeld_core::KeyMeldError::ValidationError(format!(
                    "Subset {} contains user {} who is not in expected_participants",
                    subset.subset_id, user_id
                )));
            }
        }

        // Check for duplicate participants within subset
        let mut seen_users = HashSet::new();
        for user_id in &subset.participants {
            if !seen_users.insert(user_id) {
                return Err(keymeld_core::KeyMeldError::ValidationError(format!(
                    "Subset {} contains duplicate user {}",
                    subset.subset_id, user_id
                )));
            }
        }
    }

    Ok(())
}

pub fn validate_initialize_keygen_session_request(
    request: &InitializeKeygenSessionRequest,
) -> Result<(), keymeld_core::KeyMeldError> {
    keymeld_core::validation::Validator::validate_vec_length(
        &request.coordinator_pubkey,
        Some(33),
        Some(65),
        "Coordinator public key",
    )?;

    keymeld_core::validation::Validator::validate_vec_length(
        &request.session_public_key,
        Some(33),
        Some(65),
        "Session public key",
    )?;
    keymeld_core::validation::Validator::validate_non_empty_string(
        &request.encrypted_session_secret,
        "Encrypted session secret",
    )?;
    Ok(())
}

pub fn validate_register_keygen_participant_request(
    request: &RegisterKeygenParticipantRequest,
    session_signature: &str,
) -> Result<(), keymeld_core::KeyMeldError> {
    keymeld_core::validation::Validator::validate_non_empty_string(
        &request.encrypted_private_key,
        "Encrypted private key",
    )?;
    keymeld_core::validation::Validator::validate_non_empty_string(
        &request.encrypted_session_data,
        "Encrypted session data",
    )?;
    keymeld_core::validation::Validator::validate_non_empty_string(
        session_signature,
        "Session signature",
    )?;
    Ok(())
}

pub fn validate_create_signing_session_request(
    request: &CreateSigningSessionRequest,
) -> Result<(), keymeld_core::KeyMeldError> {
    keymeld_core::validation::Validator::validate_timeout_range(Some(request.timeout_secs))?;
    validate_batch_signing_request(&request.batch_items)?;
    Ok(())
}

pub fn validate_batch_signing_request(
    batch_items: &[SigningBatchItem],
) -> Result<(), keymeld_core::KeyMeldError> {
    use std::collections::HashSet;

    // Validate batch size
    if batch_items.is_empty() {
        return Err(keymeld_core::KeyMeldError::ValidationError(
            "Batch items cannot be empty".to_string(),
        ));
    }
    if batch_items.len() > MAX_BATCH_SIZE {
        return Err(keymeld_core::KeyMeldError::ValidationError(format!(
            "Batch size {} exceeds maximum of {}",
            batch_items.len(),
            MAX_BATCH_SIZE
        )));
    }

    // Validate unique batch item IDs
    let mut seen_ids = HashSet::new();
    for item in batch_items {
        if !seen_ids.insert(item.batch_item_id) {
            return Err(keymeld_core::KeyMeldError::ValidationError(format!(
                "Duplicate batch_item_id: {}",
                item.batch_item_id
            )));
        }

        // Validate each item's message hash
        keymeld_core::validation::Validator::validate_vec_length(
            &item.message_hash,
            Some(32),
            Some(32),
            &format!("Message hash for batch item {}", item.batch_item_id),
        )?;

        // Validate signing mode
        match &item.signing_mode {
            SigningMode::Regular { encrypted_message } => {
                keymeld_core::validation::Validator::validate_non_empty_string(
                    encrypted_message,
                    &format!("Encrypted message for batch item {}", item.batch_item_id),
                )?;
            }
            SigningMode::Adaptor {
                encrypted_message,
                encrypted_adaptor_configs,
            } => {
                keymeld_core::validation::Validator::validate_non_empty_string(
                    encrypted_message,
                    &format!("Encrypted message for batch item {}", item.batch_item_id),
                )?;
                keymeld_core::validation::Validator::validate_non_empty_string(
                    encrypted_adaptor_configs,
                    &format!(
                        "Encrypted adaptor configs for batch item {}",
                        item.batch_item_id
                    ),
                )?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enclave_listing_does_not_require_operator_counts() {
        let listing: ListEnclavesResponse = serde_json::from_value(serde_json::json!({
            "enclaves": [{
                "enclave_id": 1, "healthy": true, "public_key": "", "attestation_document": "",
                "key_epoch": 1, "key_generation_time": 0, "last_health_check": 0
            }],
            "total_enclaves": 1, "healthy_enclaves": 1
        }))
        .unwrap();
        assert_eq!(listing.enclaves[0].key_epoch, 1);
    }

    #[test]
    fn enclave_listing_accepts_and_drops_operator_counts_from_older_gateways() {
        let listing: ListEnclavesResponse = serde_json::from_value(serde_json::json!({
            "enclaves": [{
                "enclave_id": 1, "healthy": true, "public_key": "", "attestation_document": "",
                "active_sessions": 3, "uptime_seconds": 60,
                "key_epoch": 1, "key_generation_time": 0, "last_health_check": 0
            }],
            "total_enclaves": 1, "healthy_enclaves": 1
        }))
        .unwrap();
        let published = serde_json::to_value(&listing).unwrap();
        assert!(published["enclaves"][0].get("active_sessions").is_none());
        assert!(published["enclaves"][0].get("uptime_seconds").is_none());
    }

    fn pubkey_for(byte: u8) -> ([u8; 32], Vec<u8>) {
        let secret = [byte; 32];
        let sk = secp256k1::SecretKey::from_byte_array(secret).unwrap();
        let pk = sk.public_key(secp256k1::SECP256K1).serialize().to_vec();
        (secret, pk)
    }

    fn valid_reserve_request() -> (ReserveKeygenSessionRequest, [u8; 32]) {
        let session_id = SessionId::new_v7();
        let coord = UserId::new_v7();
        let peer = UserId::new_v7();
        let (creator_sk, creator_pk) = pubkey_for(1);
        let (_, signing_pk) = pubkey_for(2);
        let (_, session_pk) = pubkey_for(3);
        let (_, coord_slot_pk) = pubkey_for(4);
        let (_, peer_slot_pk) = pubkey_for(5);

        let subset = SubsetDefinition::with_id(Uuid::now_v7(), vec![coord.clone(), peer.clone()]);
        let manifest = SessionAuthorizationManifest {
            keygen_session_id: session_id.clone(),
            coordinator_user_id: coord.clone(),
            creator_pubkey: creator_pk,
            signing_pubkey: signing_pk,
            session_public_key: session_pk,
            participant_verifiers: BTreeMap::from([
                (coord.clone(), coord_slot_pk),
                (peer.clone(), peer_slot_pk),
            ]),
            timeout_secs: 300,
            max_signing_sessions: Some(5),
            encrypted_taproot_tweak: "tweak-hex".into(),
            subset_definitions: vec![subset.clone().into()],
            deposit_scope: None,
        };
        let signed = SignedSessionManifest::sign(manifest, &creator_sk).unwrap();
        let request = ReserveKeygenSessionRequest {
            authorization_manifest: signed,
            keygen_session_id: session_id,
            coordinator_user_id: coord.clone(),
            expected_participants: vec![coord, peer],
            timeout_secs: 300,
            max_signing_sessions: Some(5),
            encrypted_taproot_tweak: "tweak-hex".into(),
            subset_definitions: vec![subset],
        };
        (request, creator_sk)
    }

    #[test]
    fn subset_id_and_signing_mode_accessors() {
        let id = Uuid::now_v7();
        let subset = SubsetDefinition::with_id(id, vec![UserId::new_v7(), UserId::new_v7()]);
        assert_eq!(subset.id(), id);

        let regular = SigningMode::Regular {
            encrypted_message: "reg-msg".into(),
        };
        assert_eq!(regular.encrypted_message(), "reg-msg");
        assert_eq!(regular.encrypted_adaptor_configs(), None);

        let adaptor = SigningMode::Adaptor {
            encrypted_message: "adp-msg".into(),
            encrypted_adaptor_configs: "adp-cfg".into(),
        };
        assert_eq!(adaptor.encrypted_message(), "adp-msg");
        assert_eq!(adaptor.encrypted_adaptor_configs(), Some("adp-cfg"));
    }

    #[test]
    fn initialize_keygen_authorization_verify_and_validate() {
        let (reserve, creator_sk) = valid_reserve_request();
        let (_, coord_pk) = pubkey_for(10);
        let (_, session_pk) = pubkey_for(11);
        let (_, enclave_pk) = pubkey_for(12);
        let (_, wrong_pk) = pubkey_for(13);

        let recipient_auth = EnclaveRecipientAuthorization::sign(
            &reserve.authorization_manifest,
            BTreeMap::from([
                (reserve.expected_participants[0].clone(), EnclaveId::from(1)),
                (reserve.expected_participants[1].clone(), EnclaveId::from(1)),
            ]),
            BTreeMap::from([(EnclaveId::from(1), enclave_pk)]),
            &creator_sk,
        )
        .unwrap();

        let mut req = InitializeKeygenSessionRequest {
            recipient_authorization: recipient_auth,
            authorization_signature: Vec::new(),
            coordinator_pubkey: coord_pk,
            session_public_key: session_pk,
            encrypted_session_secret: "secret-hex".into(),
            encrypted_session_data: "data-hex".into(),
            enclave_key_epoch: 1,
        };
        req.sign_authorization(&reserve.keygen_session_id, &creator_sk)
            .unwrap();

        let creator_pk = &reserve.authorization_manifest.manifest.creator_pubkey;
        req.verify_authorization(&reserve.keygen_session_id, creator_pk)
            .unwrap();
        assert!(req
            .verify_authorization(&reserve.keygen_session_id, &wrong_pk)
            .is_err());
        assert!(req
            .verify_authorization(&SessionId::new_v7(), creator_pk)
            .is_err());

        validate_initialize_keygen_session_request(&req).unwrap();
        let mut empty_secret = req.clone();
        empty_secret.encrypted_session_secret.clear();
        assert!(validate_initialize_keygen_session_request(&empty_secret).is_err());
    }

    #[test]
    fn create_signing_request_enclave_batch_items_and_validation() {
        let (signing_sk, _) = pubkey_for(20);
        let keygen_id = SessionId::new_v7();
        let signing_id = SessionId::new_v7();
        let subset_id = Uuid::now_v7();
        let item = SigningBatchItem::new(
            vec![0xAA; 32],
            "tweak".into(),
            SigningMode::Adaptor {
                encrypted_message: "enc-msg".into(),
                encrypted_adaptor_configs: "enc-cfg".into(),
            },
        )
        .with_subset(subset_id);
        let enclave_item = item.to_enclave_batch_item();
        let auth = SigningAuthorization::sign(
            &signing_sk,
            &keygen_id,
            &signing_id,
            120,
            std::slice::from_ref(&enclave_item),
        )
        .unwrap();
        let req = CreateSigningSessionRequest {
            signing_authorization: auth,
            signing_session_id: signing_id,
            keygen_session_id: keygen_id,
            timeout_secs: 120,
            batch_items: vec![item.clone()],
        };

        let items = req.enclave_batch_items();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].batch_item_id, item.batch_item_id);
        assert_eq!(items[0].encrypted_message, "enc-msg");
        assert_eq!(
            items[0].encrypted_adaptor_configs.as_deref(),
            Some("enc-cfg")
        );
        assert_eq!(items[0].subset_id, Some(subset_id));

        validate_create_signing_session_request(&req).unwrap();
        let mut zero_timeout = req.clone();
        zero_timeout.timeout_secs = 0;
        assert!(validate_create_signing_session_request(&zero_timeout).is_err());
    }

    #[test]
    fn auth_scope_digests_are_hex_and_input_sensitive() {
        let (_, auth_pk) = pubkey_for(30);
        let req1 = ReserveKeySlotRequest {
            key_id: KeyId::new_v7(),
            user_id: UserId::new_v7(),
            auth_pubkey: auth_pk.clone(),
        };
        let req2 = ReserveKeySlotRequest {
            key_id: KeyId::new_v7(),
            user_id: req1.user_id.clone(),
            auth_pubkey: auth_pk,
        };
        let scope1 = req1.auth_scope().unwrap();
        let scope2 = req2.auth_scope().unwrap();
        assert_eq!(
            scope1,
            hex::encode(
                keymeld_core::authorization::authorization_digest("reserve-user-key", &req1)
                    .unwrap()
            )
        );
        assert_eq!(scope1.len(), 64);
        assert_ne!(scope1, scope2);

        let sign1 = SignSingleRequest {
            user_id: UserId::new_v7(),
            key_id: KeyId::new_v7(),
            encrypted_message: "msg1".into(),
            signature_type: SignatureType::SchnorrBip340,
            encrypted_session_secret: "sec1".into(),
            approval_signature: vec![1; 64],
            approval_timestamp: 1_700_000_000,
        };
        let sign_scope = sign1.auth_scope().unwrap();
        assert_eq!(
            sign_scope,
            hex::encode(
                keymeld_core::authorization::authorization_digest("sign-single", &sign1).unwrap()
            )
        );
        assert_eq!(sign_scope.len(), 64);
    }

    #[test]
    fn validate_reserve_keygen_checks_every_manifest_field() {
        let (valid, _) = valid_reserve_request();
        validate_reserve_keygen_session_request(&valid).unwrap();

        // Tampered manifest signature
        let mut bad_sig = valid.clone();
        bad_sig.authorization_manifest.signature[0] ^= 0xFF;
        assert!(validate_reserve_keygen_session_request(&bad_sig).is_err());

        // 1. Duplicate participant in expected_participants (set still equals verifiers)
        let mut dup_participant = valid.clone();
        dup_participant
            .expected_participants
            .push(valid.expected_participants[0].clone());
        assert!(validate_reserve_keygen_session_request(&dup_participant).is_err());

        // 2. Different participant set (same len, no dupes)
        let mut wrong_participants = valid.clone();
        wrong_participants.expected_participants[1] = UserId::new_v7();
        assert!(validate_reserve_keygen_session_request(&wrong_participants).is_err());

        // 3. Different keygen_session_id
        let mut wrong_session = valid.clone();
        wrong_session.keygen_session_id = SessionId::new_v7();
        assert!(validate_reserve_keygen_session_request(&wrong_session).is_err());

        // 4. Different coordinator_user_id
        let mut wrong_coord = valid.clone();
        wrong_coord.coordinator_user_id = valid.expected_participants[1].clone();
        assert!(validate_reserve_keygen_session_request(&wrong_coord).is_err());

        // 5. Different timeout_secs
        let mut wrong_timeout = valid.clone();
        wrong_timeout.timeout_secs = 301;
        assert!(validate_reserve_keygen_session_request(&wrong_timeout).is_err());

        // 6. Different max_signing_sessions
        let mut wrong_max = valid.clone();
        wrong_max.max_signing_sessions = Some(6);
        assert!(validate_reserve_keygen_session_request(&wrong_max).is_err());

        // 7. Different encrypted_taproot_tweak
        let mut wrong_tweak = valid.clone();
        wrong_tweak.encrypted_taproot_tweak = "other-tweak".into();
        assert!(validate_reserve_keygen_session_request(&wrong_tweak).is_err());

        // 8. Different subset_definitions
        let mut wrong_subsets = valid.clone();
        wrong_subsets.subset_definitions.clear();
        assert!(validate_reserve_keygen_session_request(&wrong_subsets).is_err());
    }

    #[test]
    fn validate_subset_definitions_enforces_bounds_and_uniqueness() {
        let u1 = UserId::new_v7();
        let u2 = UserId::new_v7();
        let u3 = UserId::new_v7();
        let expected = vec![u1.clone(), u2.clone(), u3.clone()];

        // Valid subsets of size 2 and 3
        let two_member = SubsetDefinition::new(vec![u1.clone(), u2.clone()]);
        let three_member = SubsetDefinition::new(vec![u1.clone(), u2.clone(), u3.clone()]);
        validate_subset_definitions(&[two_member.clone(), three_member], &expected).unwrap();

        // Exact MAX_SUBSET_DEFINITIONS passes; MAX + 1 fails
        let exact_max: Vec<SubsetDefinition> = (0..MAX_SUBSET_DEFINITIONS)
            .map(|_| SubsetDefinition::new(vec![u1.clone(), u2.clone()]))
            .collect();
        validate_subset_definitions(&exact_max, &expected).unwrap();

        let mut over_max = exact_max;
        over_max.push(SubsetDefinition::new(vec![u1.clone(), u2.clone()]));
        assert!(validate_subset_definitions(&over_max, &expected).is_err());

        // Duplicate subset_id fails
        let dup_id = SubsetDefinition::with_id(two_member.subset_id, vec![u1.clone(), u3.clone()]);
        assert!(validate_subset_definitions(&[two_member, dup_id], &expected).is_err());

        // Fewer than 2 participants fails
        let single_member = SubsetDefinition::new(vec![u1.clone()]);
        assert!(validate_subset_definitions(&[single_member], &expected).is_err());

        // Unknown participant fails
        let unknown_member = SubsetDefinition::new(vec![u1.clone(), UserId::new_v7()]);
        assert!(validate_subset_definitions(&[unknown_member], &expected).is_err());

        // Duplicate participant within a subset fails
        let dup_user = SubsetDefinition::new(vec![u1.clone(), u1]);
        assert!(validate_subset_definitions(&[dup_user], &expected).is_err());
    }

    #[test]
    fn validate_register_participant_and_batch_signing_requests() {
        let (slot_sk, _) = pubkey_for(40);
        let (_, pk) = pubkey_for(41);
        let (_, auth_pk) = pubkey_for(42);
        let session_id = SessionId::new_v7();
        let user_id = UserId::new_v7();
        let ctx = RegistrationContext {
            keygen_session_id: session_id.clone(),
            manifest_hash: vec![1; 32],
            user_id: user_id.clone(),
            enclave_id: EnclaveId::from(1),
            enclave_key_epoch: 1,
            public_key: pk.clone(),
            auth_pubkey: auth_pk.clone(),
            require_signing_approval: false,
        };
        let reg_auth = RegistrationAuthorization::sign(&slot_sk, ctx, "aabb").unwrap();
        let req = RegisterKeygenParticipantRequest {
            registration_authorization: reg_auth,
            keygen_session_id: session_id,
            user_id,
            encrypted_private_key: "aabb".into(),
            public_key: pk,
            encrypted_session_data: "ccdd".into(),
            enclave_public_key: "eeff".into(),
            enclave_key_epoch: 1,
            require_signing_approval: false,
            auth_pubkey: auth_pk,
        };
        validate_register_keygen_participant_request(&req, "sig").unwrap();
        assert!(validate_register_keygen_participant_request(&req, "").is_err());
        let mut empty_key = req.clone();
        empty_key.encrypted_private_key.clear();
        assert!(validate_register_keygen_participant_request(&empty_key, "sig").is_err());

        // Batch signing validation
        let make_item = || {
            SigningBatchItem::new(
                vec![0x11; 32],
                "tweak".into(),
                SigningMode::Regular {
                    encrypted_message: "msg".into(),
                },
            )
        };
        assert!(validate_batch_signing_request(&[]).is_err());
        validate_batch_signing_request(&[make_item()]).unwrap();

        let exact_max: Vec<SigningBatchItem> = (0..MAX_BATCH_SIZE).map(|_| make_item()).collect();
        validate_batch_signing_request(&exact_max).unwrap();

        let mut over_max = exact_max;
        over_max.push(make_item());
        assert!(validate_batch_signing_request(&over_max).is_err());

        let item = make_item();
        assert!(validate_batch_signing_request(&[item.clone(), item]).is_err());
    }
}
