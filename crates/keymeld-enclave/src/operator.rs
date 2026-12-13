use anyhow::Result;
use dashmap::DashMap;
use hex;
use keymeld_core::{
    identifiers::{EnclaveId, SessionId},
    managed_socket::ServerCommandHandler,
    protocol::{
        AggregatePublicKeyResponse, AttestationError, Command, ConfigureCommand,
        ConfiguredResponse, CryptoError, EnclaveCommand, EnclaveError, EnclaveOutcome,
        ErrorResponse, FinalSignatureResponse, InitKeygenSessionCommand, InitSigningSessionCommand,
        InternalError, KeygenCommand, KeygenInitializedResponse, KeygenOutcome, MusigCommand,
        MusigOutcome, NonceError, NoncesResponse, Outcome, PartialSignatureResponse,
        ParticipantsAddedBatchResponse, PublicInfoResponse, SessionError, SignatureData,
        SigningCommand, SigningOutcome, SystemCommand, SystemOutcome,
    },
};
use uuid::Uuid;

use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::{debug, error, info};
use zeroize::Zeroize;

use crate::{
    attestation::AttestationManager,
    operations::{
        context_aware_session::ContextAwareSession,
        create_signing_musig_from_keygen,
        session_context::{create_signing_session_context, KeygenSessionContext, SessionContext},
        states::{KeygenStatus, OperatorStatus, SigningStatus},
        user_key_handler::handle_user_key_command,
        user_key_store::UserKeyStore,
        EnclaveSharedContext, KeygenInitialized, SigningInitialized,
    },
    queue::Queue,
};

#[derive(Debug, Clone)]
pub struct SecurePrivateKey {
    pub key: Vec<u8>,
}

pub struct EnclaveCommandHandler {
    operator: Arc<EnclaveOperator>,
}

impl EnclaveCommandHandler {
    pub fn new(operator: Arc<EnclaveOperator>) -> Self {
        Self { operator }
    }
}

impl ServerCommandHandler<Command, Outcome> for EnclaveCommandHandler {
    fn handle_command(
        &self,
        command: Command,
    ) -> Pin<Box<dyn Future<Output = Result<Outcome, anyhow::Error>> + Send + '_>> {
        Box::pin(async move {
            // Never return Err — the generic transport layer has no way to send
            // a typed error response. Instead, catch all errors and wrap them as
            // EnclaveOutcome::Error so the client always gets a response.
            match self.operator.handle_command(command.clone()).await {
                Ok(outcome) => Ok(outcome),
                Err(e) => {
                    error!(
                        "Enclave operation failed for command {}: {}",
                        command.command, e
                    );
                    Ok(Outcome::new(
                        command,
                        EnclaveOutcome::Error(ErrorResponse { error: e }),
                    ))
                }
            }
        })
    }
}

/// Held sessions by kind and state. A signing session is finished once this enclave's
/// part in its round has ended.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionCounts {
    pub(crate) keygen_registering: usize,
    pub(crate) keygen_completed: usize,
    pub(crate) keygen_failed: usize,
    pub(crate) signing_active: usize,
    pub(crate) signing_finished: usize,
    #[cfg(feature = "escrow")]
    pub(crate) escrow: crate::operations::escrow::MemoryUsage,
    #[cfg(feature = "escrow")]
    pub(crate) escrow_unavailable: usize,
}

pub struct EnclaveOperator {
    pub enclave_id: EnclaveId,
    pub sessions: Arc<DashMap<SessionId, ContextAwareSession>>,
    /// User key store for single-signer operations
    pub user_key_store: Arc<UserKeyStore>,
    pub attestation_manager: Option<AttestationManager>,
    pub public_key: Arc<RwLock<Vec<u8>>>,
    pub private_key: Arc<RwLock<Vec<u8>>>,
    master_dek: Arc<RwLock<Option<[u8; 32]>>>,
    pub enclave_public_keys: Arc<DashMap<EnclaveId, String>>,
    context: Arc<RwLock<EnclaveSharedContext>>,
    queue: Queue,
    startup_time: u64,
    key_generation_time: u64,
    key_epoch: AtomicU32,
    keys_initialized: AtomicBool,
    configure_lock: tokio::sync::Mutex<()>,
    pub(crate) development_mode: bool,
    pub(crate) confidential: crate::confidential::ConfidentialDispatcher,
}

impl EnclaveOperator {
    pub async fn handle_command(&self, command: Command) -> Result<Outcome, EnclaveError> {
        if let EnclaveCommand::Confidential(envelope) = &command.command {
            return self.handle_confidential(command.clone(), envelope).await;
        }
        let mut ids = crate::confidential::referenced_sessions(&command.command);
        ids.sort();
        ids.dedup();
        let mut _session_gates = Vec::with_capacity(ids.len());
        for id in &ids {
            _session_gates.push(self.confidential.lock(id).await?);
        }
        if ids.iter().any(|id| {
            self.sessions.get(id).is_some_and(|session| {
                session
                    .enclave_context
                    .read()
                    .map(|context| context.confidential_dispatch)
                    .unwrap_or(true)
            })
        }) {
            return Err(crate::confidential::rejected());
        }
        self.confidential.reject_legacy(&command.command)?;
        self.handle_native_command(command, false).await
    }

    pub(crate) fn confidential_key_epoch(&self) -> u64 {
        self.key_epoch.load(Ordering::Relaxed) as u64
    }

    pub(crate) async fn handle_native_command(
        &self,
        command: Command,
        confidential: bool,
    ) -> Result<Outcome, EnclaveError> {
        info!("command: {}", command.command);

        if matches!(
            &command.command,
            EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(_)))
        ) {
            self.escrow_capabilities()
                .require_escrow()
                .map_err(|error| {
                    EnclaveError::Validation(keymeld_core::protocol::ValidationError::Other(
                        error.to_string(),
                    ))
                })?;
        }

        let enclave_outcome = match &command.command {
            EnclaveCommand::Confidential(_) => return Err(crate::confidential::rejected()),
            EnclaveCommand::System(system_cmd) => {
                self.handle_system_command(system_cmd.clone(), confidential)
                    .await
            }
            EnclaveCommand::Musig(musig_cmd) => {
                self.handle_musig_command(command.clone(), musig_cmd.clone(), confidential)
                    .await
            }
            EnclaveCommand::UserKey(user_key_cmd) => {
                // Get the enclave context for crypto operations
                let enclave_ctx = self.context.read().unwrap().clone();

                // Handle user key command
                let outcome = handle_user_key_command(
                    user_key_cmd.clone(),
                    &self.user_key_store,
                    &enclave_ctx,
                    Some(&self.sessions),
                )
                .await?;

                Ok(EnclaveOutcome::UserKey(outcome))
            }
        }?;

        Ok(Outcome::new(command, enclave_outcome))
    }

    async fn handle_system_command(
        &self,
        command: SystemCommand,
        confidential: bool,
    ) -> Result<EnclaveOutcome, EnclaveError> {
        match command {
            SystemCommand::DescribeEscrowVerifiers => {
                if !confidential {
                    return Err(crate::confidential::rejected());
                }
                Ok(EnclaveOutcome::System(SystemOutcome::EscrowVerifiers(
                    self.context.read().unwrap().escrow_verifiers.describe()?,
                )))
            }
            SystemCommand::GetEscrowCapabilities => Ok(EnclaveOutcome::System(
                SystemOutcome::EscrowCapabilities(self.escrow_capabilities()),
            )),
            SystemCommand::CheckKeygenSession {
                keygen_session_id,
                recipient_authorization,
            } => {
                let Some(session) = self.sessions.get(&keygen_session_id) else {
                    return Ok(EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(
                        false,
                    )));
                };
                let matches = matches!(
                    &session.status,
                    OperatorStatus::Keygen(KeygenStatus::Completed(_))
                ) && recipient_authorization.keygen_session_id == keygen_session_id
                    && matches!(&session.session_context, SessionContext::Keygen(context)
                        if context.recipient_authorization.as_ref() == Some(&recipient_authorization));
                if !matches {
                    return Err(EnclaveError::Validation(keymeld_core::protocol::ValidationError::Other(
                        "Existing keygen session does not match the completed authorized session being restored".into(),
                    )));
                }
                Ok(EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(
                    true,
                )))
            }
            SystemCommand::ValidateRegistration(cmd) => {
                let mut context = self.context.read().unwrap().clone();
                context.confidential_dispatch = confidential;
                let envelope = crate::operations::registration::validate_registration(
                    &cmd.authorization_manifest,
                    &cmd.participant,
                    &context,
                    Some(self.key_epoch.load(Ordering::Relaxed) as u64),
                )?;
                Ok(EnclaveOutcome::System(
                    SystemOutcome::RegistrationValidated(
                        keymeld_core::protocol::RegistrationValidatedResponse {
                            public_key: envelope.context.public_key.clone(),
                            auth_pubkey: envelope.context.auth_pubkey.clone(),
                        },
                    ),
                ))
            }

            SystemCommand::Ping => Ok(EnclaveOutcome::System(SystemOutcome::Pong)),
            SystemCommand::Configure(cmd) => {
                self.handle_configure(cmd)
                    .await
                    .map(|response| match response {
                        Some(configured) => {
                            EnclaveOutcome::System(SystemOutcome::Configured(configured))
                        }
                        None => EnclaveOutcome::System(SystemOutcome::Success),
                    })
            }
            SystemCommand::GetPublicInfo => self.handle_get_public_info().await,
            SystemCommand::GetAttestation { nonce } => self.handle_get_attestation(&nonce).await,
            SystemCommand::ClearSession(cmd) => {
                let session_id = cmd.keygen_session_id.or(cmd.signing_session_id).ok_or(
                    EnclaveError::Session(SessionError::InvalidId(
                        "Either keygen_session_id or signing_session_id must be provided"
                            .to_string(),
                    )),
                )?;

                self.drop_session(&session_id);
                Ok(EnclaveOutcome::System(SystemOutcome::Success))
            }
        }
    }

    async fn handle_musig_command(
        &self,
        command: Command,
        musig_command: MusigCommand,
        confidential: bool,
    ) -> Result<EnclaveOutcome, EnclaveError> {
        let session_id = command.command.session_id()?;

        info!(
            "Routing command {} to session {} through queue",
            command.command, session_id
        );

        if !self.sessions.contains_key(&session_id) {
            self.create_session_if_init_command(&musig_command, confidential)
                .await?;
        }

        self.queue
            .process_command(session_id.clone(), command)
            .await?;

        self.extract_response_from_session(&session_id, &musig_command)
            .await
    }

    async fn create_session_if_init_command(
        &self,
        command: &MusigCommand,
        confidential: bool,
    ) -> Result<(), EnclaveError> {
        match command {
            MusigCommand::Signing(SigningCommand::InitSession(cmd)) => {
                self.create_signing_session(cmd).await
            }
            MusigCommand::Keygen(KeygenCommand::InitSession(cmd)) => {
                self.create_keygen_session(cmd, confidential).await
            }
            _ => {
                // Non-init commands expect session to already exist
                let session_id = EnclaveCommand::Musig(command.clone()).session_id()?;
                Err(EnclaveError::Session(SessionError::NotFound(session_id)))
            }
        }
    }

    async fn create_signing_session(
        &self,
        cmd: &InitSigningSessionCommand,
    ) -> Result<(), EnclaveError> {
        info!(
            "Creating new signing session: {} from keygen session: {}",
            cmd.signing_session_id, cmd.keygen_session_id
        );

        // Build the session while holding the keygen session lock, then drop the lock
        // before inserting to avoid DashMap deadlock when keygen and signing session
        // IDs hash to the same shard
        let session = {
            let keygen_session =
                self.sessions
                    .get(&cmd.keygen_session_id)
                    .ok_or(EnclaveError::Session(SessionError::NotFound(
                        cmd.keygen_session_id.clone(),
                    )))?;

            let keygen_data = keygen_session.extract_keygen_data()?;

            let signing_processor = create_signing_musig_from_keygen(&keygen_data, cmd)?;

            let signing_context = create_signing_session_context(cmd, &keygen_data)?;

            let initial_state = SigningInitialized::new(
                cmd.signing_session_id.clone(),
                keygen_data.session_secret.clone(),
                keygen_data.coordinator_data.clone(),
                signing_processor,
            );

            ContextAwareSession::new(
                OperatorStatus::Signing(SigningStatus::Initialized(initial_state)),
                SessionContext::Signing(Box::new(signing_context)),
                keygen_session.enclave_context.clone(),
            )
            // keygen_session lock is dropped here at end of block
        };

        self.sessions
            .insert(cmd.signing_session_id.clone(), session);

        info!("Created signing session: {}", cmd.signing_session_id);
        Ok(())
    }

    async fn create_keygen_session(
        &self,
        cmd: &InitKeygenSessionCommand,
        confidential: bool,
    ) -> Result<(), EnclaveError> {
        info!("Creating new keygen session: {}", cmd.keygen_session_id);

        let context = if confidential {
            let mut context = self.context.read().unwrap().clone();
            context.confidential_dispatch = true;
            Arc::new(RwLock::new(context))
        } else {
            self.context.clone()
        };
        let keygen_context = KeygenSessionContext::from((cmd, &context));
        let session_context = SessionContext::Keygen(Box::new(keygen_context));

        let initial_state = KeygenInitialized::new(cmd.keygen_session_id.clone());

        let session = ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Initialized(initial_state)),
            session_context,
            context,
        );

        self.sessions.insert(cmd.keygen_session_id.clone(), session);

        info!("Created keygen session: {}", cmd.keygen_session_id);
        Ok(())
    }

    async fn extract_response_from_session(
        &self,
        session_id: &SessionId,
        command: &MusigCommand,
    ) -> Result<EnclaveOutcome, EnclaveError> {
        #[cfg(feature = "escrow")]
        if let MusigCommand::Keygen(KeygenCommand::Escrow(command)) = command {
            let snapshot = {
                let session = self.sessions.get(session_id).ok_or_else(|| {
                    EnclaveError::Session(SessionError::NotFound(session_id.clone()))
                })?;
                escrow_session_snapshot(&session)?
            };
            let context = self.context.read().unwrap().clone();
            let response = crate::operations::escrow::handle_snapshot(
                &snapshot,
                &context,
                command,
                self.key_epoch.load(Ordering::Relaxed) as u64,
            )
            .await?;
            return Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                KeygenOutcome::Escrow(Box::new(response)),
            )));
        }
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| EnclaveError::Session(SessionError::NotFound(session_id.clone())))?;

        match command {
            MusigCommand::Keygen(keygen_cmd) => {
                self.extract_keygen_response(&session, keygen_cmd).await
            }
            MusigCommand::Signing(signing_cmd) => {
                self.extract_signing_response(&session, signing_cmd).await
            }
        }
    }

    async fn extract_keygen_response(
        &self,
        session: &ContextAwareSession,
        command: &KeygenCommand,
    ) -> Result<EnclaveOutcome, EnclaveError> {
        match command {
            KeygenCommand::InitSession(_cmd) => match &session.status {
                OperatorStatus::Keygen(keygen_status) => {
                    let response = Self::extract_keygen_init_response(
                        keygen_status,
                        &session.session_context,
                    )?;
                    Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(response)))
                }
                _ => Err(EnclaveError::Internal(InternalError::Other(
                    "Expected keygen status for keygen command".to_string(),
                ))),
            },
            KeygenCommand::GetAggregatePublicKey(_cmd) => {
                let keygen_data = session.extract_keygen_data()?;

                // Get session secret for encryption
                let session_secret = match &session.session_context {
                    SessionContext::Keygen(ctx) => {
                        ctx.session_secret.as_ref().ok_or_else(|| {
                            EnclaveError::Internal(InternalError::Other(
                                "Session secret not available for encryption".to_string(),
                            ))
                        })?
                    }
                    _ => {
                        return Err(EnclaveError::Internal(InternalError::Other(
                            "Expected keygen session context for aggregate public key".to_string(),
                        )))
                    }
                };

                // Encrypt the aggregate public key
                let encrypted = session_secret
                    .encrypt(&keygen_data.aggregate_public_key, "aggregate_public_key")
                    .map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encrypt aggregate public key: {}",
                            e
                        )))
                    })?;

                let encrypted_aggregate_public_key = encrypted.to_hex().map_err(|e| {
                    EnclaveError::Internal(InternalError::Other(format!(
                        "Failed to encode encrypted aggregate public key: {}",
                        e
                    )))
                })?;

                // Encrypt subset aggregate public keys
                let mut encrypted_subset_aggregates = BTreeMap::new();
                for (subset_id, pubkey_bytes) in &keygen_data.subset_aggregate_keys {
                    let encrypted = session_secret
                        .encrypt(pubkey_bytes, "subset_aggregate_public_key")
                        .map_err(|e| {
                            EnclaveError::Internal(InternalError::Other(format!(
                                "Failed to encrypt subset {} aggregate public key: {}",
                                subset_id, e
                            )))
                        })?;

                    let encrypted_hex = encrypted.to_hex().map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encode encrypted subset {} aggregate public key: {}",
                            subset_id, e
                        )))
                    })?;

                    encrypted_subset_aggregates.insert(*subset_id, encrypted_hex);
                }

                Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                    KeygenOutcome::AggregatePublicKey(AggregatePublicKeyResponse {
                        keygen_session_id: session.session_id().to_owned(),
                        encrypted_roster: self.encrypt_participant_roster(&keygen_data)?,
                        encrypted_aggregate_public_key,
                        participant_count: keygen_data.participants.len(),
                        encrypted_subset_aggregates,
                    }),
                )))
            }
            #[cfg(feature = "escrow")]
            KeygenCommand::Escrow(_) => Err(EnclaveError::Validation(
                keymeld_core::protocol::ValidationError::Other(
                    "Escrow dispatch requires an owned session snapshot".into(),
                ),
            )),
            #[cfg(not(feature = "escrow"))]
            // Report the canonical capability error so a build without escrow
            // answers with the same message everywhere it is refused.
            KeygenCommand::Escrow(_) => Err(EnclaveError::Validation(
                keymeld_core::protocol::ValidationError::Other(
                    keymeld_core::escrow_capabilities::EscrowCapabilityError::EscrowNotCompiled
                        .to_string(),
                ),
            )),

            KeygenCommand::AddParticipantsBatch(_cmd) => {
                // Extract batch response data from the session state
                match &session.status {
                    OperatorStatus::Keygen(KeygenStatus::Distributing(distributing)) => {
                        let batch_data = distributing.batch_encrypted_keys();
                        let participant_ids: Vec<_> =
                            batch_data.iter().map(|(uid, _)| uid.clone()).collect();

                        Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                            KeygenOutcome::ParticipantsAddedBatch(ParticipantsAddedBatchResponse {
                                participants: participant_ids,
                                encrypted_public_keys: batch_data,
                            }),
                        )))
                    }
                    OperatorStatus::Keygen(KeygenStatus::Completed(completed)) => {
                        let batch_data = completed.batch_encrypted_keys();
                        let participant_ids: Vec<_> =
                            batch_data.iter().map(|(uid, _)| uid.clone()).collect();

                        Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                            KeygenOutcome::ParticipantsAddedBatch(ParticipantsAddedBatchResponse {
                                participants: participant_ids,
                                encrypted_public_keys: batch_data,
                            }),
                        )))
                    }
                    _ => {
                        // Return empty batch response if not in expected state
                        Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                            KeygenOutcome::ParticipantsAddedBatch(ParticipantsAddedBatchResponse {
                                participants: Vec::new(),
                                encrypted_public_keys: Vec::new(),
                            }),
                        )))
                    }
                }
            }

            KeygenCommand::DistributeParticipantPublicKeysBatch(_cmd) => {
                // Check if the session completed after distributing keys
                match &session.status {
                    OperatorStatus::Keygen(KeygenStatus::Completed(_completed)) => {
                        // Session completed - return aggregate public key
                        let keygen_data = session.extract_keygen_data()?;

                        // Get session secret for encryption
                        let session_secret = match &session.session_context {
                            SessionContext::Keygen(ctx) => {
                                ctx.session_secret.as_ref().ok_or_else(|| {
                                    EnclaveError::Internal(InternalError::Other(
                                        "Session secret not available for encryption".to_string(),
                                    ))
                                })?
                            }
                            _ => {
                                return Err(EnclaveError::Internal(InternalError::Other(
                                    "Expected keygen session context for aggregate public key"
                                        .to_string(),
                                )))
                            }
                        };

                        // Encrypt the aggregate public key
                        let encrypted = session_secret
                            .encrypt(&keygen_data.aggregate_public_key, "aggregate_public_key")
                            .map_err(|e| {
                                EnclaveError::Internal(InternalError::Other(format!(
                                    "Failed to encrypt aggregate public key: {}",
                                    e
                                )))
                            })?;

                        let encrypted_aggregate_public_key = encrypted.to_hex().map_err(|e| {
                            EnclaveError::Internal(InternalError::Other(format!(
                                "Failed to encode encrypted aggregate public key: {}",
                                e
                            )))
                        })?;

                        // Encrypt subset aggregate public keys
                        let mut encrypted_subset_aggregates = BTreeMap::new();
                        for (subset_id, pubkey_bytes) in &keygen_data.subset_aggregate_keys {
                            let encrypted = session_secret
                                .encrypt(pubkey_bytes, "subset_aggregate_public_key")
                                .map_err(|e| {
                                    EnclaveError::Internal(InternalError::Other(format!(
                                        "Failed to encrypt subset {} aggregate public key: {}",
                                        subset_id, e
                                    )))
                                })?;

                            let encrypted_hex = encrypted.to_hex().map_err(|e| {
                                EnclaveError::Internal(InternalError::Other(format!(
                                    "Failed to encode encrypted subset {} aggregate public key: {}",
                                    subset_id, e
                                )))
                            })?;

                            encrypted_subset_aggregates.insert(*subset_id, encrypted_hex);
                        }

                        Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                            KeygenOutcome::AggregatePublicKey(AggregatePublicKeyResponse {
                                keygen_session_id: session.session_id().to_owned(),
                                encrypted_roster: self.encrypt_participant_roster(&keygen_data)?,
                                encrypted_aggregate_public_key,
                                participant_count: keygen_data.participants.len(),
                                encrypted_subset_aggregates,
                            }),
                        )))
                    }
                    _ => {
                        // Still in progress or other state
                        Ok(EnclaveOutcome::Musig(MusigOutcome::Keygen(
                            KeygenOutcome::Success,
                        )))
                    }
                }
            }
        }
    }

    fn encrypt_participant_roster(
        &self,
        data: &crate::operations::KeygenSessionData<'_>,
    ) -> Result<String, EnclaveError> {
        use keymeld_core::authorization::{ParticipantRoster, SignedRoster, ROSTER_CONTEXT};
        let invalid = |message: String| EnclaveError::Internal(InternalError::Other(message));
        let metadata = data.musig_processor.get_session_metadata_public();
        let manifest = metadata
            .authorization_manifest
            .as_ref()
            .ok_or_else(|| invalid("Missing session authorization manifest".into()))?;
        let roster = ParticipantRoster {
            keygen_session_id: manifest.manifest.keygen_session_id.clone(),
            manifest_hash: manifest.digest().map_err(|e| invalid(e.to_string()))?,
            participants: metadata
                .participant_public_keys
                .iter()
                .map(|(id, key)| (id.clone(), key.serialize().to_vec()))
                .collect(),
            registrations: metadata.registrations.clone(),
            aggregate_public_key: data.aggregate_public_key.clone(),
            subset_aggregate_keys: data.subset_aggregate_keys.clone(),
            subset_definitions: metadata.subset_definitions.clone(),
            taproot_tweak: metadata.taproot_tweak.clone(),
        };
        let context = self.context.read().unwrap();
        let secret = zeroize::Zeroizing::new(
            <[u8; 32]>::try_from(context.private_key.as_slice())
                .map_err(|_| invalid("Invalid enclave private key".into()))?,
        );
        let signed = SignedRoster::sign(roster, &secret).map_err(|e| invalid(e.to_string()))?;
        signed
            .verify_registrations(manifest)
            .map_err(|e| invalid(e.to_string()))?;
        let payload = serde_json::to_vec(&signed).map_err(|e| invalid(e.to_string()))?;
        data.session_secret
            .encrypt(&payload, ROSTER_CONTEXT)
            .and_then(|value| value.to_hex())
            .map_err(|e| invalid(e.to_string()))
    }

    async fn extract_signing_response(
        &self,
        session: &ContextAwareSession,
        command: &SigningCommand,
    ) -> Result<EnclaveOutcome, EnclaveError> {
        match command {
            SigningCommand::InitSession(cmd) => match &session.status {
                OperatorStatus::Signing(signing_status) => {
                    let response = Self::extract_nonces_response(
                        signing_status,
                        &session.session_context,
                        cmd,
                    )?;
                    Ok(EnclaveOutcome::Musig(MusigOutcome::Signing(
                        SigningOutcome::Nonces(response),
                    )))
                }
                _ => Err(EnclaveError::Internal(InternalError::Other(
                    "Expected signing status for signing command".to_string(),
                ))),
            },
            SigningCommand::DistributeNonces(_cmd) => match &session.status {
                OperatorStatus::Signing(signing_status) => {
                    let response = Self::extract_partial_signature_response(
                        signing_status,
                        &session.session_context,
                    )?;
                    Ok(EnclaveOutcome::Musig(MusigOutcome::Signing(
                        SigningOutcome::PartialSignature(response),
                    )))
                }
                _ => Err(EnclaveError::Internal(InternalError::Other(
                    "Expected signing status for signing command".to_string(),
                ))),
            },
            SigningCommand::FinalizeSignature(_cmd) => match &session.status {
                OperatorStatus::Signing(signing_status) => {
                    let response = Self::extract_final_signature_response(
                        signing_status,
                        &session.session_context,
                    )?;
                    Ok(EnclaveOutcome::Musig(MusigOutcome::Signing(
                        SigningOutcome::FinalSignature(response),
                    )))
                }
                _ => Err(EnclaveError::Internal(InternalError::Other(
                    "Expected signing status for signing command".to_string(),
                ))),
            },
        }
    }

    fn extract_keygen_init_response(
        keygen_status: &KeygenStatus,
        session_context: &SessionContext,
    ) -> Result<KeygenOutcome, EnclaveError> {
        // Get the session ID from whatever state we're in
        let session_id = match keygen_status {
            KeygenStatus::Initialized(state) => state.session_id.clone(),
            KeygenStatus::Distributing(state) => state.session_id().clone(),
            KeygenStatus::Completed(state) => state.session_id().clone(),
            KeygenStatus::Failed(state) => state.session_id.clone(),
        };

        debug!(
            "extract_keygen_init_response for session {} in state {}",
            session_id, keygen_status
        );

        // Extract encrypted session secrets from session context
        // This works regardless of which keygen state we're in, since the session context
        // persists the session_secret and enclave public keys after initialization
        match session_context {
            SessionContext::Keygen(keygen_ctx) => {
                debug!(
                    "Keygen context - session_secret: {}, enclave_public_keys: {}",
                    keygen_ctx.session_secret.is_some(),
                    keygen_ctx.session_enclave_public_keys.len()
                );

                if let Some(session_secret) = &keygen_ctx.session_secret {
                    // This is a coordinator enclave - create encrypted session secrets for each enclave
                    let mut secrets = Vec::new();
                    for (enclave_id, enclave_public_key) in &keygen_ctx.session_enclave_public_keys
                    {
                        // Encrypt session secret with target enclave's public key
                        match keymeld_core::crypto::SecureCrypto::ecies_encrypt_from_hex(
                            enclave_public_key,
                            session_secret.as_bytes(),
                        ) {
                            Ok(encrypted_bytes) => {
                                secrets.push(keymeld_core::protocol::EncryptedSessionSecret {
                                    target_enclave_id: *enclave_id,
                                    encrypted_session_secret: hex::encode(encrypted_bytes),
                                });
                            }
                            Err(e) => {
                                info!(
                                    "Failed to encrypt session secret for enclave {}: {}",
                                    enclave_id, e
                                );
                            }
                        }
                    }
                    debug!(
                        "Coordinator returning KeygenInitialized with {} encrypted secrets",
                        secrets.len()
                    );
                    Ok(KeygenOutcome::KeygenInitialized(
                        KeygenInitializedResponse {
                            keygen_session_id: session_id,
                            encrypted_session_secrets: secrets,
                        },
                    ))
                } else {
                    // Non-coordinator enclave - return Success (gateway expects this)
                    debug!(
                        "Non-coordinator returning Success for session {}",
                        session_id
                    );
                    Ok(KeygenOutcome::Success)
                }
            }
            _ => Ok(KeygenOutcome::Success),
        }
    }

    /// Remove a session together with the task that served it.
    pub(crate) fn drop_session(&self, session_id: &SessionId) {
        self.sessions.remove(session_id);
        self.queue.forget_session(session_id);
    }

    #[cfg(feature = "escrow")]
    pub(crate) fn response_budget(
        &self,
    ) -> Option<std::sync::Arc<crate::operations::response_budget::ResponseBudget>> {
        self.context
            .read()
            .ok()
            .map(|context| context.response_budget.clone())
    }

    /// The sessions this enclave holds, by kind and state. Counts only, so that they can
    /// be logged where the host reads them.
    pub(crate) fn session_counts(&self) -> SessionCounts {
        let mut counts = SessionCounts::default();
        for session in self.sessions.iter() {
            match &session.status {
                OperatorStatus::Keygen(KeygenStatus::Completed(completed)) => {
                    counts.keygen_completed += 1;
                    #[cfg(feature = "escrow")]
                    match completed
                        .musig_processor()
                        .get_session_metadata_public()
                        .escrow_state
                        .memory_usage()
                    {
                        Some(usage) => {
                            counts.escrow.response_bytes += usage.response_bytes;
                            counts.escrow.preparations += usage.preparations;
                            counts.escrow.executions += usage.executions;
                            counts.escrow.receipt_bytes += usage.receipt_bytes;
                            counts.escrow.permits += usage.permits;
                            counts.escrow.prepared_bytes += usage.prepared_bytes;
                            counts.escrow.scope_bytes += usage.scope_bytes;
                            counts.escrow.binding_bytes += usage.binding_bytes;
                        }
                        None => counts.escrow_unavailable += 1,
                    }
                    #[cfg(not(feature = "escrow"))]
                    let _ = completed;
                }
                OperatorStatus::Keygen(KeygenStatus::Failed(_)) => counts.keygen_failed += 1,
                OperatorStatus::Keygen(_) => counts.keygen_registering += 1,
                OperatorStatus::Signing(_) if session.signing_round_finished() => {
                    counts.signing_finished += 1
                }
                OperatorStatus::Signing(_) => counts.signing_active += 1,
            }
        }
        counts
    }

    async fn handle_get_public_info(&self) -> Result<EnclaveOutcome, EnclaveError> {
        let active_sessions_count = self.sessions.iter().count() as u32;
        let attestation_document = if self.get_public_key().is_empty() {
            None
        } else if let Some(attestation_manager) = &self.attestation_manager {
            let public_key = self.get_public_key();
            match attestation_manager.get_identity_attestation_with_data(Some(&public_key)) {
                Ok(Some(attestation_doc)) => Some(attestation_doc),
                Ok(None) => None,
                Err(e) => {
                    return Err(EnclaveError::Attestation(
                        AttestationError::GenerationFailed(format!("{e}")),
                    ));
                }
            }
        } else {
            None
        };

        Ok(EnclaveOutcome::System(SystemOutcome::PublicInfo(
            PublicInfoResponse {
                authorization_protocol_version: 2,
                public_key: hex::encode(&*self.public_key.read().unwrap()),
                attestation_document,
                active_sessions: active_sessions_count,
                uptime_seconds: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .saturating_sub(self.startup_time),
                key_epoch: self.key_epoch.load(Ordering::Relaxed) as u64,
                key_generation_time: self.key_generation_time,
            },
        )))
    }

    async fn handle_get_attestation(&self, nonce: &[u8]) -> Result<EnclaveOutcome, EnclaveError> {
        if nonce.len() != 32 {
            return Err(EnclaveError::Attestation(
                AttestationError::GenerationFailed(
                    "Attestation requires a 32-byte challenge".into(),
                ),
            ));
        }
        if let Some(attestation_manager) = &self.attestation_manager {
            let public_key = self.get_public_key();
            match attestation_manager.get_identity_attestation_with_nonce(&public_key, nonce) {
                Ok(Some(attestation_doc)) => Ok(EnclaveOutcome::System(
                    SystemOutcome::Attestation(attestation_doc),
                )),
                Ok(None) => Err(EnclaveError::Attestation(
                    AttestationError::GenerationFailed("No attestation available".to_string()),
                )),
                Err(e) => Err(EnclaveError::Attestation(
                    AttestationError::GenerationFailed(format!("{e}")),
                )),
            }
        } else {
            Err(EnclaveError::Attestation(
                AttestationError::GenerationFailed("Attestation manager not available".to_string()),
            ))
        }
    }

    pub fn new(enclave_id: EnclaveId) -> Result<Self, EnclaveError> {
        let escrow_capabilities =
            keymeld_core::escrow_capabilities::EscrowCapabilities::for_service(cfg!(
                feature = "escrow"
            ));
        let startup_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| {
                error!("Failed to get system time: {}", e);
                EnclaveError::Internal(InternalError::SystemTime)
            })?
            .as_secs();

        info!(
            "Enclave {} starting with startup time: {} (keys will be initialized via Configure command)",
            enclave_id, startup_time
        );

        let sessions: Arc<DashMap<SessionId, ContextAwareSession>> = Arc::new(DashMap::new());
        let user_key_store = Arc::new(UserKeyStore::new());
        let enclave_public_keys = Arc::new(DashMap::new());
        let queue = Queue::new(sessions.clone());

        // Initialize context with empty keys - will be populated during Configure command
        let context = Arc::new(RwLock::new(EnclaveSharedContext::new(
            enclave_id,
            Vec::new(), // Will be set during Configure
            Vec::new(), // Will be set during Configure
            None,       // Attestation manager will be set during Configure command
            keymeld_core::managed_socket::config::TimeoutConfig::default(),
        )));
        context.write().unwrap().escrow_capabilities = escrow_capabilities;
        Ok(EnclaveOperator {
            enclave_id,
            sessions,
            user_key_store,
            attestation_manager: None,
            public_key: Arc::new(RwLock::new(Vec::new())),
            private_key: Arc::new(RwLock::new(Vec::new())),
            master_dek: Arc::new(RwLock::new(None)),
            enclave_public_keys,
            context,
            queue,
            startup_time,
            key_generation_time: startup_time,
            key_epoch: AtomicU32::new(1),
            keys_initialized: AtomicBool::new(false),
            configure_lock: tokio::sync::Mutex::new(()),
            development_mode: false,
            confidential: Default::default(),
        })
    }

    pub fn with_verifiers(
        enclave_id: EnclaveId,
        registry: crate::escrow_verifier::VerifierRegistry,
    ) -> Result<Self, EnclaveError> {
        let operator = Self::new(enclave_id)?;
        operator.context.write().unwrap().escrow_verifiers = Arc::new(registry);
        Ok(operator)
    }

    /// Install deterministic keys for in-process protocol fixtures only.
    /// Production enclave images must not enable the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_test_keys(&self, secret: [u8; 32]) {
        let key = secp256k1::SecretKey::from_byte_array(secret).unwrap();
        let public = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &key)
            .serialize()
            .to_vec();
        *self.private_key.write().unwrap() = secret.to_vec();
        *self.public_key.write().unwrap() = public.clone();
        let mut context = self.context.write().unwrap();
        context.private_key = secret.to_vec();
        context.public_key = public;
    }

    pub fn get_public_key(&self) -> Vec<u8> {
        self.public_key.read().unwrap().clone()
    }

    pub fn escrow_capabilities(&self) -> keymeld_core::escrow_capabilities::EscrowCapabilities {
        self.context.read().unwrap().escrow_capabilities
    }

    async fn handle_configure(
        &self,
        cmd: ConfigureCommand,
    ) -> Result<Option<ConfiguredResponse>, EnclaveError> {
        let _configuration = self.configure_lock.lock().await;
        if self.keys_initialized.load(Ordering::Acquire) {
            return Err(EnclaveError::Internal(InternalError::Other(
                "Enclave is already configured; restart to change its configuration".into(),
            )));
        }
        if cmd.enclave_id != self.enclave_id {
            return Err(EnclaveError::Internal(InternalError::Other(
                "Configure enclave identity mismatch".into(),
            )));
        }
        info!(
            "Configuring enclave {}, key_epoch: {:?}, kms_config: {}",
            cmd.enclave_id,
            cmd.key_epoch,
            if cmd.kms_endpoint.is_some() {
                "provided"
            } else {
                "not provided"
            }
        );

        if let Some(new_epoch) = cmd.key_epoch {
            let new_epoch = new_epoch as u32;
            let current_epoch = self.key_epoch.load(Ordering::Relaxed);

            if new_epoch != current_epoch {
                info!(
                    "Manager updating epoch from {} to {} (enclave restart detected)",
                    current_epoch, new_epoch
                );
                self.key_epoch.store(new_epoch, Ordering::Relaxed);
            } else {
                info!("Epoch {} confirmed by manager", current_epoch);
            }
        }

        // Track whether we received keys (restart) or generated new ones
        let provided_keys = cmd.encrypted_dek.is_some() && cmd.encrypted_private_key.is_some();

        let configured_response = if let (Some(kms_endpoint), Some(kms_key_id)) =
            (cmd.kms_endpoint, cmd.kms_key_id)
        {
            info!("Initializing enclave keys via KMS");

            let target = crate::kms_transport::KmsTarget::validate(
                &kms_endpoint,
                &kms_key_id,
                std::env::var("AWS_REGION").ok().as_deref(),
                self.development_mode,
            )
            .map_err(|e| EnclaveError::Crypto(CryptoError::Other(e.to_string())))?;
            let kms_client = target
                .client()
                .await
                .map_err(|e| EnclaveError::Crypto(CryptoError::Other(e.to_string())))?;

            let mut temp_context = EnclaveSharedContext::new(
                self.enclave_id,
                Vec::new(),
                Vec::new(),
                self.attestation_manager.clone(),
                keymeld_core::managed_socket::config::TimeoutConfig::default(),
            );

            let (encrypted_dek, encrypted_private_key, public_key): (Vec<u8>, Vec<u8>, Vec<u8>) =
                if self.development_mode {
                    temp_context
                        .init_keys_with_kms_development(
                            &kms_client,
                            &kms_key_id,
                            cmd.encrypted_dek.clone(),
                            cmd.encrypted_private_key.clone(),
                        )
                        .await?
                } else {
                    temp_context
                        .init_keys_with_kms(
                            &kms_client,
                            &kms_key_id,
                            cmd.encrypted_dek.clone(),
                            cmd.encrypted_private_key.clone(),
                        )
                        .await?
                };

            *self.public_key.write().unwrap() = public_key.clone();
            *self.private_key.write().unwrap() = temp_context.private_key.clone();
            *self.master_dek.write().unwrap() = temp_context.master_dek;
            self.keys_initialized.store(true, Ordering::Relaxed);

            // Update operator-owned context with the new keys
            {
                let mut context = self.context.write().unwrap();
                context.public_key = public_key.clone();
                context.private_key = temp_context.private_key.clone();
                context.master_dek = temp_context.master_dek;
                context.attestation_manager = self.attestation_manager.clone();
            }

            info!(
                "Keys initialized successfully, public_key: {}, newly_generated: {}",
                hex::encode(&public_key[..8]),
                !provided_keys
            );

            // Return the encrypted keys so gateway can store them
            Some(ConfiguredResponse {
                encrypted_dek,
                encrypted_private_key,
                public_key,
                newly_generated: !provided_keys,
            })
        } else {
            // No KMS configuration cannot initialize key custody.
            None
        };

        let current_epoch = self.key_epoch.load(Ordering::Relaxed);
        let public_key = self.public_key.read().unwrap();
        let public_key_str = if public_key.len() >= 8 {
            hex::encode(&public_key[..8])
        } else {
            "not initialized".to_string()
        };

        info!(
            "Enclave {} configured successfully. Current epoch: {}, public key: {}",
            cmd.enclave_id, current_epoch, public_key_str
        );

        Ok(configured_response)
    }

    // Helper methods to extract responses from signing states
    fn extract_nonces_response(
        signing_status: &SigningStatus,
        session_context: &SessionContext,
        cmd: &InitSigningSessionCommand,
    ) -> Result<NoncesResponse, EnclaveError> {
        match signing_status {
            SigningStatus::CollectingNonces(state) => {
                // Get session secret for encryption
                let session_secret = match session_context {
                    SessionContext::Signing(ctx) => {
                        ctx.session_secret.as_ref().ok_or_else(|| {
                            EnclaveError::Internal(InternalError::Other(
                                "Session secret not available for encryption".to_string(),
                            ))
                        })?
                    }
                    _ => {
                        return Err(EnclaveError::Internal(InternalError::Other(
                            "Expected signing session context for nonce response".to_string(),
                        )))
                    }
                };

                // Extract nonces for all user_ids in the command
                let mut nonces = Vec::new();
                for user_id in &cmd.user_ids {
                    // Get batch nonce data for this user
                    let batch_nonce_data =
                        state
                            .get_user_batch_nonce_data(user_id)
                            .ok_or(EnclaveError::Nonce(NonceError::GenerationFailed {
                                user_id: user_id.clone(),
                                error: "Batch nonce not found".to_string(),
                            }))?;

                    // Wrap in NonceData::Batch for protocol compatibility (boxing the values)
                    let boxed_batch_nonce_data: BTreeMap<
                        Uuid,
                        Box<keymeld_core::protocol::NonceData>,
                    > = batch_nonce_data
                        .into_iter()
                        .map(|(k, v)| (k, Box::new(v)))
                        .collect();
                    let nonce_data =
                        keymeld_core::protocol::NonceData::Batch(boxed_batch_nonce_data);

                    // Encrypt the nonce data (already in correct NonceData format)
                    let encrypted_nonce = session_secret
                        .encrypt_value(&nonce_data, "nonce_data")
                        .map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encrypt nonce data for user {}: {}",
                            user_id, e
                        )))
                    })?;

                    let encrypted_nonce_data = encrypted_nonce.to_hex().map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encode encrypted nonce for user {}: {}",
                            user_id, e
                        )))
                    })?;

                    nonces.push((user_id.clone(), encrypted_nonce_data));
                }

                Ok(NoncesResponse {
                    signing_session_id: cmd.signing_session_id.clone(),
                    keygen_session_id: cmd.keygen_session_id.clone(),
                    nonces,
                })
            }
            _ => Err(EnclaveError::Internal(InternalError::Other(
                "Nonce not available in current signing state".to_string(),
            ))),
        }
    }

    fn extract_partial_signature_response(
        signing_status: &SigningStatus,
        session_context: &SessionContext,
    ) -> Result<PartialSignatureResponse, EnclaveError> {
        match signing_status {
            SigningStatus::CollectingPartialSignatures(state) => {
                info!(
                    "Extracting partial signatures from CollectingPartialSignatures state for session {}",
                    state.session_id()
                );

                // Get session secret for encryption
                let session_secret = match session_context {
                    SessionContext::Signing(ctx) => {
                        ctx.session_secret.as_ref().ok_or_else(|| {
                            EnclaveError::Internal(InternalError::Other(
                                "Session secret not available for encryption".to_string(),
                            ))
                        })?
                    }
                    _ => {
                        return Err(EnclaveError::Internal(InternalError::Other(
                            "Expected signing session context for partial signature response"
                                .to_string(),
                        )))
                    }
                };

                // Extract partial signatures for ALL users on this enclave
                let users_in_session = state.musig_processor().get_users_in_session();

                if users_in_session.is_empty() {
                    return Err(EnclaveError::Internal(InternalError::Other(
                        "No users found in session for partial signature extraction".to_string(),
                    )));
                }

                let mut partial_signatures = Vec::new();

                // Process each user on this enclave (batch-only mode)
                for user_id in &users_in_session {
                    // Get batch partial signatures for this user
                    let batch_sigs = state
                        .musig_processor()
                        .get_user_batch_partial_signatures(user_id)
                        .map_err(|e| {
                            EnclaveError::Internal(InternalError::Other(format!(
                                "Failed to get batch partial signatures for user {}: {}",
                                user_id, e
                            )))
                        })?;

                    // Convert to SignatureData::Batch
                    let batch_sig_map: BTreeMap<Uuid, Box<SignatureData>> = batch_sigs
                        .into_iter()
                        .map(|(batch_item_id, sig_data)| {
                            let sig = match sig_data {
                                crate::musig::signatures::BatchPartialSigData::Regular {
                                    signature,
                                    ..
                                } => {
                                    let partial_sig =
                                        musig2::PartialSignature::from_slice(&signature)
                                            .expect("Invalid partial signature");
                                    keymeld_core::protocol::SignatureData::Regular(partial_sig)
                                }
                                crate::musig::signatures::BatchPartialSigData::Adaptor(
                                    adaptor_sigs,
                                ) => {
                                    let adaptor_signatures: Vec<(Uuid, musig2::PartialSignature)> =
                                        adaptor_sigs
                                            .into_iter()
                                            .map(|(adaptor_id, sig_bytes, _)| {
                                                let partial_sig =
                                                    musig2::PartialSignature::from_slice(
                                                        &sig_bytes,
                                                    )
                                                    .expect("Invalid adaptor partial signature");
                                                (adaptor_id, partial_sig)
                                            })
                                            .collect();
                                    keymeld_core::protocol::SignatureData::Adaptor(
                                        adaptor_signatures,
                                    )
                                }
                            };
                            (batch_item_id, Box::new(sig))
                        })
                        .collect();

                    let signature_data =
                        keymeld_core::protocol::SignatureData::Batch(batch_sig_map);

                    // Encrypt the signature data
                    let encrypted_sig = session_secret
                        .encrypt_value(&signature_data, "signature_data")
                        .map_err(|e| {
                            EnclaveError::Internal(InternalError::Other(format!(
                                "Failed to encrypt signature data for user {}: {}",
                                user_id, e
                            )))
                        })?;

                    let encrypted_signature_data = encrypted_sig.to_hex().map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encode encrypted signature for user {}: {}",
                            user_id, e
                        )))
                    })?;

                    partial_signatures.push((user_id.clone(), encrypted_signature_data));
                }

                info!(
                    "Extracted {} partial signatures for session {}",
                    partial_signatures.len(),
                    state.session_id()
                );

                Ok(PartialSignatureResponse { partial_signatures })
            }
            _ => Err(EnclaveError::Internal(InternalError::Other(
                "Partial signature not available in current signing state".to_string(),
            ))),
        }
    }

    fn extract_final_signature_response(
        signing_status: &SigningStatus,
        session_context: &SessionContext,
    ) -> Result<FinalSignatureResponse, EnclaveError> {
        match signing_status {
            SigningStatus::Completed(state) => {
                let (signing_session_id, keygen_session_id, _session_secret) = match session_context
                {
                    SessionContext::Signing(ctx) => {
                        let session_secret = ctx.session_secret.as_ref().ok_or_else(|| {
                            EnclaveError::Internal(InternalError::Other(
                                "Session secret not available for encryption".to_string(),
                            ))
                        })?;
                        (&ctx.session_id, &ctx.keygen_session_id, session_secret)
                    }
                    _ => {
                        return Err(EnclaveError::Internal(InternalError::Other(
                            "Expected signing session context for final signature".to_string(),
                        )))
                    }
                };

                info!(
                    "Extracting final signature from Completed state for session {}",
                    signing_session_id
                );

                // Get the already-encrypted signature from the Completed state
                let encrypted_final_signature =
                    state.encrypted_signed_message().to_hex().map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encode encrypted signature: {}",
                            e
                        )))
                    })?;

                // Get adaptor signatures if available (already encrypted in Completed state)
                let encrypted_adaptor_signatures = match state.encrypted_adaptor_signatures() {
                    Some(encrypted) => Some(encrypted.to_hex().map_err(|e| {
                        EnclaveError::Internal(InternalError::Other(format!(
                            "Failed to encode encrypted adaptor signatures: {}",
                            e
                        )))
                    })?),
                    None => None,
                };

                let participant_count = state.participant_count() as usize;

                // Get batch_items from the musig processor metadata
                let batch_items = state
                    .musig_processor()
                    .get_session_metadata()
                    .batch_items
                    .clone();

                // Build batch results from batch_items or create a single result
                let batch_results = if state.is_batch() {
                    // Batch mode: use the per-batch-item encrypted signatures from Completed state
                    let mut results = Vec::new();

                    // Get regular batch signatures
                    for (batch_item_id, encrypted_sig) in state.encrypted_batch_signatures() {
                        let encrypted_sig_hex = encrypted_sig.to_hex().map_err(|e| {
                            EnclaveError::Internal(InternalError::Other(format!(
                                "Failed to encode batch signature for {}: {}",
                                batch_item_id, e
                            )))
                        })?;

                        // Check if there's an adaptor signature for this batch item
                        let adaptor_sig_hex = state
                            .encrypted_batch_adaptor_signatures()
                            .get(batch_item_id)
                            .map(|enc| {
                                enc.to_hex().map_err(|e| {
                                    EnclaveError::Internal(InternalError::Other(format!(
                                        "Failed to encode batch adaptor signature for {}: {}",
                                        batch_item_id, e
                                    )))
                                })
                            })
                            .transpose()?;

                        results.push(keymeld_core::protocol::EnclaveBatchResult {
                            batch_item_id: *batch_item_id,
                            encrypted_final_signature: Some(encrypted_sig_hex),
                            encrypted_adaptor_signatures: adaptor_sig_hex,
                            error: None,
                        });
                    }

                    // Add any adaptor-only batch items (items with only adaptor signatures)
                    for (batch_item_id, encrypted_adaptor) in
                        state.encrypted_batch_adaptor_signatures()
                    {
                        // Skip if we already added this batch item from regular signatures
                        if state
                            .encrypted_batch_signatures()
                            .contains_key(batch_item_id)
                        {
                            continue;
                        }

                        let adaptor_sig_hex = encrypted_adaptor.to_hex().map_err(|e| {
                            EnclaveError::Internal(InternalError::Other(format!(
                                "Failed to encode batch adaptor signature for {}: {}",
                                batch_item_id, e
                            )))
                        })?;

                        results.push(keymeld_core::protocol::EnclaveBatchResult {
                            batch_item_id: *batch_item_id,
                            encrypted_final_signature: None,
                            encrypted_adaptor_signatures: Some(adaptor_sig_hex),
                            error: None,
                        });
                    }

                    info!(
                        "Built {} batch results for signing session {}",
                        results.len(),
                        signing_session_id
                    );

                    results
                } else if batch_items.is_empty() {
                    // Single message mode: create a batch of 1 using UUIDv7
                    let batch_item_id = Uuid::now_v7();
                    vec![keymeld_core::protocol::EnclaveBatchResult {
                        batch_item_id,
                        encrypted_final_signature: Some(encrypted_final_signature),
                        encrypted_adaptor_signatures,
                        error: None,
                    }]
                } else {
                    // Legacy batch mode (shouldn't be reached with new implementation)
                    // Fall back to single signature for all items
                    batch_items
                        .keys()
                        .map(|batch_item_id| keymeld_core::protocol::EnclaveBatchResult {
                            batch_item_id: *batch_item_id,
                            encrypted_final_signature: Some(encrypted_final_signature.clone()),
                            encrypted_adaptor_signatures: encrypted_adaptor_signatures.clone(),
                            error: None,
                        })
                        .collect()
                };

                Ok(FinalSignatureResponse {
                    signing_session_id: signing_session_id.clone(),
                    keygen_session_id: keygen_session_id.clone(),
                    participant_count,
                    batch_results,
                })
            }
            _ => Err(EnclaveError::Internal(InternalError::Other(
                "Final signature not available in current signing state".to_string(),
            ))),
        }
    }
}

/// The escrow view of a keygen session. A completed session serves every escrow operation;
/// one whose participants are still registering serves only unbound permissions.
#[cfg(feature = "escrow")]
fn escrow_session_snapshot(
    session: &ContextAwareSession,
) -> Result<crate::operations::escrow::EscrowSessionSnapshot, EnclaveError> {
    match &session.status {
        OperatorStatus::Keygen(KeygenStatus::Completed(completed)) => Ok(
            crate::operations::escrow::EscrowSessionSnapshot::new(completed),
        ),
        OperatorStatus::Keygen(KeygenStatus::Distributing(distributing)) => {
            Ok(crate::operations::escrow::EscrowSessionSnapshot::registering(distributing))
        }
        _ => Err(EnclaveError::Validation(
            keymeld_core::protocol::ValidationError::Other(
                "Escrow operations require an initialized keygen session".into(),
            ),
        )),
    }
}

impl Drop for EnclaveOperator {
    fn drop(&mut self) {
        info!("Dropping EnclaveOperator and zeroizing sensitive data");
        if let Ok(mut private_key) = self.private_key.write() {
            private_key.zeroize();
        }
        if let Ok(mut master_dek) = self.master_dek.write() {
            if let Some(ref mut dek) = *master_dek {
                dek.zeroize();
            }
        }
    }
}

#[cfg(test)]
mod escrow_capability_tests {
    use super::*;

    #[tokio::test]
    async fn generic_escrow_gate_uses_its_own_build_feature() {
        use keymeld_core::escrow::{
            protocol::{EscrowCommand, Operation, Payload, RequestContext},
            ApplicationContext, EscrowContext,
        };
        let operator = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        let caps = operator
            .handle_command(Command::new(EnclaveCommand::System(
                SystemCommand::GetEscrowCapabilities,
            )))
            .await
            .unwrap();
        let EnclaveOutcome::System(SystemOutcome::EscrowCapabilities(caps)) = caps.response else {
            panic!("missing generic capabilities")
        };
        assert_eq!(caps.escrow, cfg!(feature = "escrow"));
        let command = EscrowCommand {
            context: RequestContext {
                schema_version: keymeld_core::escrow::SCHEMA_VERSION,
                operation: Operation::Bind,
                escrow: EscrowContext {
                    keygen_session_id: SessionId::new_v7(),
                    user_id: keymeld_core::UserId::new_v7(),
                    escrow_id: uuid::Uuid::now_v7(),
                    manifest_digest: [0; 32],
                    application: ApplicationContext::commit("example".into(), 1, b"scope").unwrap(),
                },
                policy_digest: [0; 32],
                request_id: uuid::Uuid::now_v7(),
                action_id: None,
                attempt: None,
                keygen_session_id: None,
            },
            encrypted_request: Payload::new(vec![1]).unwrap(),
            authorization: vec![],
        };
        let result = operator
            .handle_command(Command::new(EnclaveCommand::Musig(MusigCommand::Keygen(
                KeygenCommand::Escrow(command),
            ))))
            .await;
        if cfg!(feature = "escrow") {
            // An enabled generic build reaches ordinary session validation. It
            // must route independently of application verifier registration.
            match result {
                Err(error) => assert!(
                    !error.to_string().contains("Unsupported capability"),
                    "{error}"
                ),
                Ok(outcome) => assert!(matches!(outcome.response, EnclaveOutcome::Error(_))),
            }
        } else {
            // A build without escrow must refuse the command. The message stays
            // generic because the confidential transport rejects this malformed
            // ciphertext before capability routing is reached; the compiled-in
            // capability itself is asserted above through GetEscrowCapabilities.
            let error = result.unwrap_err().to_string();
            assert!(
                !error.contains("Escrow operations require a completed keygen session"),
                "escrow routing must not run in a build without the feature: {error}"
            );
        }
    }

    #[tokio::test]
    async fn handle_configure_rejects_enclave_id_mismatch_and_double_configure() {
        let operator = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        let initial_epoch = operator.confidential_key_epoch();

        // 1. Mismatched enclave_id is rejected before touching epoch or KMS.
        let wrong_id = ConfigureCommand {
            enclave_id: EnclaveId::new(2),
            key_epoch: Some(7),
            kms_endpoint: None,
            kms_key_id: None,
            encrypted_dek: None,
            encrypted_private_key: None,
        };
        let err = operator
            .handle_configure(wrong_id)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("identity mismatch"), "{err}");
        assert_eq!(operator.confidential_key_epoch(), initial_epoch);

        // 2. Once keys_initialized is set, a second configure is rejected.
        operator.keys_initialized.store(true, Ordering::Release);
        let double_cfg = ConfigureCommand {
            enclave_id: EnclaveId::new(1),
            key_epoch: Some(8),
            kms_endpoint: None,
            kms_key_id: None,
            encrypted_dek: None,
            encrypted_private_key: None,
        };
        let err = operator
            .handle_configure(double_cfg)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("already configured"), "{err}");
        assert_eq!(operator.confidential_key_epoch(), initial_epoch);
    }

    #[tokio::test]
    async fn operator_system_commands_extractors_configure_and_drop_zeroize() {
        use axum::{body::Bytes, http::StatusCode, routing::post, Json, Router};
        use base64::{engine::general_purpose::STANDARD, Engine};
        use keymeld_core::authorization::{
            EnclaveRecipientAuthorization, SessionAuthorizationManifest, SignedSessionManifest,
        };
        use keymeld_core::protocol::DistributeParticipantPublicKeysBatchCommand;
        use secp256k1::{PublicKey, Secp256k1, SecretKey};
        use serde_json::{json, Value};

        let pubkey = |b: u8| {
            PublicKey::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_byte_array([b; 32]).unwrap(),
            )
            .serialize()
            .to_vec()
        };

        // 1. confidential_key_epoch reflects stored value (not hardcoded 1).
        let operator = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        operator.key_epoch.store(7, Ordering::Relaxed);
        assert_eq!(operator.confidential_key_epoch(), 7);

        // 2. DescribeEscrowVerifiers requires confidential == true.
        assert!(operator
            .handle_system_command(SystemCommand::DescribeEscrowVerifiers, false)
            .await
            .is_err());
        let verifiers_out = operator
            .handle_system_command(SystemCommand::DescribeEscrowVerifiers, true)
            .await
            .unwrap();
        assert!(matches!(
            verifiers_out,
            EnclaveOutcome::System(SystemOutcome::EscrowVerifiers(_))
        ));

        // 3. handle_get_attestation checks nonce.len() == 32.
        let err_short = operator
            .handle_get_attestation(&[0u8; 31])
            .await
            .unwrap_err()
            .to_string();
        assert!(err_short.contains("32-byte challenge"), "{err_short}");
        let err_mgr = operator
            .handle_get_attestation(&[0u8; 32])
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_mgr.contains("Attestation manager not available"),
            "{err_mgr}"
        );

        // 4. CheckKeygenSession enforces Completed status, matching session id, and matching
        //    recipient_authorization.
        let session_id = SessionId::new_v7();
        let user_id = keymeld_core::UserId::new_v7();
        let manifest = SignedSessionManifest::sign(
            SessionAuthorizationManifest {
                keygen_session_id: session_id.clone(),
                coordinator_user_id: user_id.clone(),
                creator_pubkey: pubkey(3),
                signing_pubkey: pubkey(4),
                session_public_key: pubkey(5),
                participant_verifiers: BTreeMap::from([(user_id.clone(), pubkey(6))]),
                timeout_secs: 300,
                max_signing_sessions: Some(5),
                encrypted_taproot_tweak: "aa".into(),
                subset_definitions: vec![],
                deposit_scope: None,
            },
            &[3; 32],
        )
        .unwrap();
        let rec_auth = EnclaveRecipientAuthorization::sign(
            &manifest,
            BTreeMap::from([(user_id.clone(), EnclaveId::new(1))]),
            BTreeMap::from([(EnclaveId::new(1), pubkey(2))]),
            &[3; 32],
        )
        .unwrap();

        let make_completed_session =
            |sid: SessionId, with_rec_auth: Option<EnclaveRecipientAuthorization>| {
                let mut proc = crate::musig::MusigProcessor::new(
                    &sid,
                    keymeld_core::protocol::TaprootTweak::None,
                    Some(1),
                    vec![user_id.clone()],
                );
                let pk = musig2::secp256k1::SecretKey::from_byte_array([9; 32])
                    .unwrap()
                    .public_key(musig2::secp256k1::SECP256K1);
                proc.add_participant(user_id.clone(), pk).unwrap();
                proc.create_key_aggregation_context(&sid).unwrap();
                let reg_auth = keymeld_core::authorization::RegistrationAuthorization::sign(
                    &[6; 32],
                    keymeld_core::authorization::RegistrationContext {
                        keygen_session_id: sid.clone(),
                        manifest_hash: manifest.digest().unwrap(),
                        user_id: user_id.clone(),
                        enclave_id: EnclaveId::new(1),
                        enclave_key_epoch: 1,
                        public_key: pk.serialize().to_vec(),
                        auth_pubkey: pubkey(7),
                        require_signing_approval: false,
                    },
                    "aabb",
                )
                .unwrap();
                proc.session_metadata.authorization_manifest = Some(manifest.clone());
                proc.session_metadata
                    .registrations
                    .insert(user_id.clone(), reg_auth);

                let completed = crate::operations::states::keygen::Completed::new(
                    sid.clone(),
                    keymeld_core::SessionSecret::new_random(),
                    None,
                    SystemTime::now(),
                    vec![],
                    vec![],
                    proc,
                );
                let mut session_ctx = SessionContext::new_keygen(sid);
                if let SessionContext::Keygen(ref mut kg_ctx) = session_ctx {
                    kg_ctx.session_secret = Some(keymeld_core::SessionSecret::new_random());
                    kg_ctx.recipient_authorization = with_rec_auth.map(Box::new);
                    kg_ctx
                        .session_enclave_public_keys
                        .insert(EnclaveId::new(1), hex::encode(pubkey(2)));
                }
                ContextAwareSession::new(
                    OperatorStatus::Keygen(KeygenStatus::Completed(completed)),
                    session_ctx,
                    operator.context.clone(),
                )
            };

        // 4a. Non-completed status with matching recipient_authorization -> Err.
        let mut init_session_ctx = SessionContext::new_keygen(session_id.clone());
        if let SessionContext::Keygen(ref mut init_ctx) = init_session_ctx {
            init_ctx.recipient_authorization = Some(Box::new(rec_auth.clone()));
        }
        operator.sessions.insert(
            session_id.clone(),
            ContextAwareSession::new(
                OperatorStatus::Keygen(KeygenStatus::Initialized(KeygenInitialized::new(
                    session_id.clone(),
                ))),
                init_session_ctx,
                operator.context.clone(),
            ),
        );
        assert!(operator
            .handle_system_command(
                SystemCommand::CheckKeygenSession {
                    keygen_session_id: session_id.clone(),
                    recipient_authorization: Box::new(rec_auth.clone()),
                },
                true,
            )
            .await
            .is_err());

        // 4b. Completed status with mismatched recipient_authorization.keygen_session_id -> Err.
        let mut wrong_sid_auth = rec_auth.clone();
        wrong_sid_auth.keygen_session_id = SessionId::new_v7();
        operator.sessions.insert(
            session_id.clone(),
            make_completed_session(session_id.clone(), Some(wrong_sid_auth.clone())),
        );
        assert!(operator
            .handle_system_command(
                SystemCommand::CheckKeygenSession {
                    keygen_session_id: session_id.clone(),
                    recipient_authorization: Box::new(wrong_sid_auth),
                },
                true,
            )
            .await
            .is_err());

        // 4c. Completed status with missing context.recipient_authorization -> Err.
        operator.sessions.insert(
            session_id.clone(),
            make_completed_session(session_id.clone(), None),
        );
        assert!(operator
            .handle_system_command(
                SystemCommand::CheckKeygenSession {
                    keygen_session_id: session_id.clone(),
                    recipient_authorization: Box::new(rec_auth.clone()),
                },
                true,
            )
            .await
            .is_err());

        // 4d. Completed status with matching recipient_authorization -> Ok(true).
        operator.sessions.insert(
            session_id.clone(),
            make_completed_session(session_id.clone(), Some(rec_auth.clone())),
        );
        let present = operator
            .handle_system_command(
                SystemCommand::CheckKeygenSession {
                    keygen_session_id: session_id.clone(),
                    recipient_authorization: Box::new(rec_auth),
                },
                true,
            )
            .await
            .unwrap();
        assert!(matches!(
            present,
            EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(true))
        ));

        // 5. extract_keygen_response returns AggregatePublicKey for Completed status,
        //    and extract_keygen_init_response returns KeygenInitialized for Keygen context.
        operator.context.write().unwrap().private_key = vec![2; 32];
        let sess_ref = operator.sessions.get(&session_id).unwrap();
        let dist_outcome = operator
            .extract_keygen_response(
                &sess_ref,
                &KeygenCommand::DistributeParticipantPublicKeysBatch(
                    DistributeParticipantPublicKeysBatchCommand {
                        keygen_session_id: session_id.clone(),
                        participants_public_keys: vec![],
                    },
                ),
            )
            .await
            .unwrap();
        assert!(matches!(
            dist_outcome,
            EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::AggregatePublicKey(_)))
        ));
        let OperatorStatus::Keygen(ref kg_status) = sess_ref.status else {
            panic!("expected keygen status");
        };
        let init_outcome =
            EnclaveOperator::extract_keygen_init_response(kg_status, &sess_ref.session_context)
                .unwrap();
        match init_outcome {
            KeygenOutcome::KeygenInitialized(resp) => {
                assert_eq!(resp.encrypted_session_secrets.len(), 1);
            }
            other => panic!("expected KeygenInitialized, got {other:?}"),
        }
        drop(sess_ref);

        // 6. handle_configure updates epoch when new_epoch != current_epoch and handles empty
        //    public_key safely; with KMS mock, newly_generated reflects !provided_keys.
        let op_no_kms = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        assert!(op_no_kms
            .handle_configure(ConfigureCommand {
                enclave_id: EnclaveId::new(1),
                key_epoch: Some(9),
                kms_endpoint: None,
                kms_key_id: None,
                encrypted_dek: None,
                encrypted_private_key: None,
            })
            .await
            .unwrap()
            .is_none());
        assert_eq!(op_no_kms.confidential_key_epoch(), 9);

        async fn dev_kms_mock(_body: Bytes) -> (StatusCode, Json<Value>) {
            (
                StatusCode::OK,
                Json(json!({
                    "KeyId": "alias/test",
                    "CiphertextBlob": STANDARD.encode(b"sealed-dek"),
                    "Plaintext": STANDARD.encode([0x33u8; 32]),
                })),
            )
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", post(dev_kms_mock)))
                .await
                .unwrap();
        });

        struct EnvGuard(Vec<(&'static str, Option<String>)>);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.0 {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
        let _env_guard = EnvGuard(vec![
            ("AWS_ACCESS_KEY_ID", std::env::var("AWS_ACCESS_KEY_ID").ok()),
            (
                "AWS_SECRET_ACCESS_KEY",
                std::env::var("AWS_SECRET_ACCESS_KEY").ok(),
            ),
            (
                "AWS_DEFAULT_REGION",
                std::env::var("AWS_DEFAULT_REGION").ok(),
            ),
            (
                "AWS_EC2_METADATA_DISABLED",
                std::env::var("AWS_EC2_METADATA_DISABLED").ok(),
            ),
        ]);
        std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
        std::env::set_var("AWS_DEFAULT_REGION", "us-west-2");
        std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");

        let mut op_gen = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        op_gen.development_mode = true;
        let gen_resp = op_gen
            .handle_configure(ConfigureCommand {
                enclave_id: EnclaveId::new(1),
                key_epoch: Some(1),
                kms_endpoint: Some(format!("http://{addr}")),
                kms_key_id: Some("alias/test".into()),
                encrypted_dek: None,
                encrypted_private_key: None,
            })
            .await
            .unwrap()
            .unwrap();
        assert!(gen_resp.newly_generated);

        let mut op_restore = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        op_restore.development_mode = true;
        let restore_resp = op_restore
            .handle_configure(ConfigureCommand {
                enclave_id: EnclaveId::new(1),
                key_epoch: Some(2),
                kms_endpoint: Some(format!("http://{addr}")),
                kms_key_id: Some("alias/test".into()),
                encrypted_dek: Some(gen_resp.encrypted_dek),
                encrypted_private_key: Some(gen_resp.encrypted_private_key),
            })
            .await
            .unwrap()
            .unwrap();
        assert!(!restore_resp.newly_generated);
        server.abort();

        // 7. Drop zeroizes private_key and master_dek in shared Arc<RwLock<...>>.
        let op_drop = EnclaveOperator::new(EnclaveId::new(1)).unwrap();
        *op_drop.private_key.write().unwrap() = vec![0x99; 32];
        *op_drop.master_dek.write().unwrap() = Some([0x77; 32]);
        let priv_arc = op_drop.private_key.clone();
        let dek_arc = op_drop.master_dek.clone();
        drop(op_drop);
        assert!(priv_arc.read().unwrap().iter().all(|&b| b == 0));
        assert_ne!(priv_arc.read().unwrap().as_slice(), &[0x99; 32]);
        assert_eq!(*dek_arc.read().unwrap(), Some([0u8; 32]));
    }
}
