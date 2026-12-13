//! Client orchestration of native MuSig2 rounds over the confidential relay.
//!
//! Journals contain private application protocol state. Persist them in trusted,
//! authenticated application storage, never in a gateway-visible plaintext row.
//! A checkpoint must complete before a command can cause an enclave side effect.

use crate::{
    confidential::{ConfidentialTransport, PinnedEnclave, PreparedConfidentialCommand},
    AuthorizationCredentials, BatchSigningItem, BatchSigningMode, KeyMeldClient, SdkError,
    SessionCredentials,
};
use keymeld_core::{
    authorization::{
        authorization_digest, EnclaveRecipientAuthorization, ParticipantApproval, SignedRoster,
        SignedSessionManifest, SigningAuthorization, ROSTER_CONTEXT, SUBSET_AGGREGATE_CONTEXT,
    },
    protocol::{
        AddParticipantsBatchCommand, AggregatePublicKeyResponse, Command, DistributeNoncesCommand,
        DistributeParticipantPublicKeysBatchCommand, EnclaveBatchItem, EnclaveBatchResult,
        EnclaveCommand, EnclaveOutcome, EnclavePublicKeyInfo, FinalizeSignatureCommand,
        GetAggregatePublicKeyCommand, InitKeygenSessionCommand, InitSigningSessionCommand,
        KeygenCommand, KeygenOutcome, MusigCommand, MusigOutcome, Outcome,
        ParticipantRegistrationData, SigningCommand, SigningOutcome, SystemCommand, SystemOutcome,
        ValidateRegistrationCommand,
    },
    EnclaveId, SessionId, UserId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::Arc,
};
use uuid::Uuid;

const MAX_JOURNAL_COMMANDS: usize = 4096;

/// An in-process identity for one unchanged checkpoint entry. It contains no
/// protocol data and is never persisted. Clones share it; deserialization and
/// mutations create a fresh identity. Holding it prevents allocation reuse
/// from making a later entry compare equal to an older one.
#[derive(Clone, Default)]
pub struct JournalEntryRevision(std::sync::Arc<()>);

impl PartialEq for JournalEntryRevision {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for JournalEntryRevision {}

impl std::fmt::Debug for JournalEntryRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JournalEntryRevision(..)")
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub type CheckpointFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SdkError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type CheckpointFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'a>>;

/// Implement using durable authenticated storage. Returning success before the
/// write is durable can make a crash retry generate a different signing round.
pub trait ConfidentialCheckpoint: Send + Sync {
    fn save<'a>(&'a self, journal: &'a ConfidentialJournal) -> CheckpointFuture<'a>;
}

#[derive(Clone, Serialize, Deserialize)]
struct JournalEntry {
    #[serde(skip)]
    revision: JournalEntryRevision,
    input_commitment: [u8; 32],
    request: PreparedConfidentialCommand,
    outcome: Option<Outcome>,
}

impl JournalEntry {
    fn record_outcome(entry: &mut Arc<Self>, outcome: &Outcome) {
        // A retry passes back this same saved outcome. Avoid invalidating an
        // unchanged entry, while newly authenticated results get a new identity.
        if entry.outcome.is_none() {
            let entry = Arc::make_mut(entry);
            entry.revision = JournalEntryRevision::default();
            entry.outcome = Some(outcome.clone());
        }
    }

    fn clear_outcome(entry: &mut Arc<Self>) {
        if entry.outcome.is_some() {
            let entry = Arc::make_mut(entry);
            entry.outcome = None;
            entry.revision = JournalEntryRevision::default();
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct SavedBatch {
    #[serde(skip)]
    revision: JournalEntryRevision,
    input_commitment: [u8; 32],
    items: Vec<EnclaveBatchItem>,
}

/// Serialize only to the authorized application's authenticated storage.
///
/// Store it as JSON or another self-describing format. Fields that later releases add are
/// omitted from JSON while unset, so a journal saved by an earlier release still decodes;
/// binary layouts such as bincode change between releases.
/// Clones share immutable entry payloads. Recording or clearing an outcome
/// detaches only that entry; independent enclave lanes cannot change each other.
/// The Arc wrappers are transparent to the existing JSON format.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ConfidentialJournal {
    commands: BTreeMap<String, Arc<JournalEntry>>,
    signing_batches: BTreeMap<SessionId, Arc<SavedBatch>>,
    opaque_route_id: Option<Uuid>,
    aborted_signing_sessions: BTreeSet<SessionId>,
}

impl ConfidentialJournal {
    /// Identity of an entry in the serialized `commands` or `signing_batches`
    /// map. A checkpoint writer can reuse that entry's authenticated encoding
    /// while this identity compares equal. Cache only after durable commit,
    /// scope caches to the same session and encryption key, and keep accounting
    /// for reused entries when applying the reconstructed-state size limit.
    pub fn checkpoint_revision(&self, collection: &str, key: &str) -> Option<JournalEntryRevision> {
        match collection {
            "commands" => self.commands.get(key).map(|entry| entry.revision.clone()),
            "signing_batches" => self
                .signing_batches
                .get(&SessionId::parse(key).ok()?)
                .map(|entry| entry.revision.clone()),
            _ => None,
        }
    }

    pub fn recorded_command(&self, stage: &str, enclave: EnclaveId) -> Option<&Command> {
        self.commands
            .get(&format!("{stage}/{}", enclave.as_u32()))
            .map(|entry| &entry.request.request().command)
    }
    pub fn command_outcome(&self, stage: &str, enclave: EnclaveId) -> Option<&Outcome> {
        self.commands
            .get(&format!("{stage}/{}", enclave.as_u32()))
            .and_then(|entry| entry.outcome.as_ref())
    }
    pub fn command_was_rejected(&self, stage: &str, enclave: EnclaveId) -> bool {
        self.command_outcome(stage, enclave)
            .is_some_and(|outcome| matches!(outcome.response, EnclaveOutcome::Error(_)))
    }
    pub fn is_signing_aborted(&self, session: &SessionId) -> bool {
        self.aborted_signing_sessions.contains(session)
    }
}

impl std::fmt::Debug for ConfidentialJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfidentialJournal")
            .field("commands", &self.commands.len())
            .field("signing_batches", &self.signing_batches.len())
            .finish_non_exhaustive()
    }
}

fn invalid(message: impl Into<String>) -> SdkError {
    SdkError::InvalidInput(message.into())
}

/// Holds attested recipients and a journal of exact requests. The caller owns
/// session creation and storage; the gateway receives no manifest or roster.
pub struct ConfidentialSession<'a> {
    transport: ConfidentialTransport<'a>,
    manifest: &'a SignedSessionManifest,
    recipients: &'a EnclaveRecipientAuthorization,
    credentials: &'a SessionCredentials,
    authority: &'a AuthorizationCredentials,
    reply_key: &'a AuthorizationCredentials,
    enclaves: BTreeMap<EnclaveId, PinnedEnclave>,
    journal: &'a mut ConfidentialJournal,
    checkpoint: &'a dyn ConfidentialCheckpoint,
}

impl<'a> ConfidentialSession<'a> {
    pub fn recorded_command(&self, stage: &str, enclave: EnclaveId) -> Option<&Command> {
        self.journal.recorded_command(stage, enclave)
    }
    pub fn command_outcome(&self, stage: &str, enclave: EnclaveId) -> Option<&Outcome> {
        self.journal.command_outcome(stage, enclave)
    }
    pub fn command_was_rejected(&self, stage: &str, enclave: EnclaveId) -> bool {
        self.journal.command_was_rejected(stage, enclave)
    }
    pub fn is_signing_aborted(&self, session: &SessionId) -> bool {
        self.journal.is_signing_aborted(session)
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        client: &'a KeyMeldClient,
        manifest: &'a SignedSessionManifest,
        recipients: &'a EnclaveRecipientAuthorization,
        expected_epochs: &BTreeMap<EnclaveId, u64>,
        credentials: &'a SessionCredentials,
        authority: &'a AuthorizationCredentials,
        reply_key: &'a AuthorizationCredentials,
        journal: &'a mut ConfidentialJournal,
        checkpoint: &'a dyn ConfidentialCheckpoint,
    ) -> Result<Self, SdkError> {
        manifest.verify()?;
        recipients.verify(manifest)?;
        let public = authority.public_key_bytes();
        if public != manifest.manifest.creator_pubkey
            || public != manifest.manifest.signing_pubkey
            || credentials.public_key_bytes() != manifest.manifest.session_public_key
            || expected_epochs.keys().collect::<BTreeSet<_>>()
                != recipients.recipient_public_keys.keys().collect()
        {
            return Err(invalid(
                "Confidential session credentials or recipient epochs differ",
            ));
        }
        let transport = ConfidentialTransport::new(client);
        let mut enclaves = BTreeMap::new();
        for (id, expected_key) in &recipients.recipient_public_keys {
            let enclave = transport.attest(*id).await?;
            if enclave.public_key() != expected_key.as_slice()
                || expected_epochs.get(id) != Some(&enclave.key_epoch())
            {
                return Err(invalid("Confidential enclave key or epoch changed"));
            }
            enclaves.insert(*id, enclave);
        }
        Ok(Self {
            transport,
            manifest,
            recipients,
            credentials,
            authority,
            reply_key,
            enclaves,
            journal,
            checkpoint,
        })
    }

    /// Checkpoint the exact encrypted request before transmission. Input is a
    /// semantic commitment before randomized inner encryption is constructed.
    pub async fn command_once<T: Serialize, F>(
        &mut self,
        stage: &str,
        enclave_id: EnclaveId,
        input: &T,
        build: F,
    ) -> Result<EnclaveOutcome, SdkError>
    where
        F: FnOnce() -> Result<EnclaveCommand, SdkError>,
    {
        let key = self.record_command(stage, enclave_id, input, build)?;
        self.execute_commands(&[(enclave_id, key)])
            .await?
            .pop()
            .ok_or_else(|| invalid("Confidential command returned no outcome"))
    }

    fn record_command<T: Serialize, F>(
        &mut self,
        stage: &str,
        enclave_id: EnclaveId,
        input: &T,
        build: F,
    ) -> Result<String, SdkError>
    where
        F: FnOnce() -> Result<EnclaveCommand, SdkError>,
    {
        if stage.is_empty() || stage.len() > 256 {
            return Err(invalid("Invalid confidential journal stage"));
        }
        let key = format!("{stage}/{}", enclave_id.as_u32());
        let commitment = self.stage_commitment(stage, enclave_id, input)?;
        let enclave = self
            .enclaves
            .get(&enclave_id)
            .ok_or_else(|| invalid("Unapproved confidential recipient"))?;
        if let Some(saved) = self.journal.commands.get(&key) {
            if saved.input_commitment != commitment {
                return Err(invalid("Confidential retry changed its original inputs"));
            }
        } else {
            if self.journal.commands.len() >= MAX_JOURNAL_COMMANDS {
                return Err(invalid("Confidential journal command limit reached"));
            }
            let route_id = *self
                .journal
                .opaque_route_id
                .get_or_insert_with(Uuid::now_v7);
            let request = self.transport.prepare(
                enclave,
                route_id,
                Command::new(build()?),
                self.authority,
                self.reply_key,
            )?;
            self.journal.commands.insert(
                key.clone(),
                Arc::new(JournalEntry {
                    revision: JournalEntryRevision::default(),
                    input_commitment: commitment,
                    request,
                    outcome: None,
                }),
            );
        }
        Ok(key)
    }

    /// Each member targets a different enclave in one protocol round. Persist all
    /// exact requests before sending any, then wait for every response even if a
    /// peer fails. A retry reuses requests and completed outcomes from the journal.
    async fn round_commands<T: Serialize + Clone>(
        &mut self,
        stage: &str,
        commands: Vec<(EnclaveId, T)>,
        build: impl Fn(T) -> EnclaveCommand,
    ) -> Result<Vec<EnclaveOutcome>, SdkError> {
        let mut seen = BTreeSet::new();
        let mut keys = Vec::with_capacity(commands.len());
        for (enclave_id, command) in commands {
            if !seen.insert(enclave_id) {
                return Err(invalid("Confidential round repeats an enclave"));
            }
            let key =
                self.record_command(stage, enclave_id, &command, || Ok(build(command.clone())))?;
            keys.push((enclave_id, key));
        }
        self.execute_commands(&keys).await
    }

    async fn execute_commands(
        &mut self,
        keys: &[(EnclaveId, String)],
    ) -> Result<Vec<EnclaveOutcome>, SdkError> {
        // Also retry a failed storage write before any transmission.
        self.checkpoint.save(self.journal).await?;
        let results = futures::future::join_all(keys.iter().map(|(id, key)| {
            let saved = &self.journal.commands[key];
            let enclave = &self.enclaves[id];
            let transport = &self.transport;
            let reply_key = self.reply_key;
            async move {
                match &saved.outcome {
                    Some(outcome) => Ok(outcome.clone()),
                    None => transport.execute(enclave, &saved.request, reply_key).await,
                }
            }
        }))
        .await;
        // Save every authenticated response, including rejections, before returning
        // the first error. A peer's transport failure must not discard successes.
        for ((_, key), result) in keys.iter().zip(&results) {
            if let Ok(outcome) = result {
                let entry = self
                    .journal
                    .commands
                    .get_mut(key)
                    .expect("recorded command");
                JournalEntry::record_outcome(entry, outcome);
            }
        }
        self.checkpoint.save(self.journal).await?;
        results
            .into_iter()
            .map(|result| Self::command_response(result?))
            .collect()
    }

    fn command_response(outcome: Outcome) -> Result<EnclaveOutcome, SdkError> {
        match outcome.response {
            EnclaveOutcome::Error(keymeld_core::protocol::ErrorResponse {
                error: keymeld_core::protocol::EnclaveError::EscrowPreparationExhausted { reason },
            }) => Err(SdkError::EscrowPreparationExhausted { reason }),
            EnclaveOutcome::Error(keymeld_core::protocol::ErrorResponse {
                error: keymeld_core::protocol::EnclaveError::EscrowPreparationBusy { reason },
            }) => Err(SdkError::EscrowPreparationBusy { reason }),
            EnclaveOutcome::Error(error) => Err(invalid(format!(
                "Enclave rejected the confidential operation: {}",
                error.error
            ))),
            response => Ok(response),
        }
    }

    /// What a journaled stage commits to: its inputs, before randomized encryption.
    fn stage_commitment<T: Serialize>(
        &self,
        stage: &str,
        enclave_id: EnclaveId,
        input: &T,
    ) -> Result<[u8; 32], SdkError> {
        Ok(authorization_digest(
            "confidential-client-stage-v1",
            &(
                self.manifest.digest()?,
                self.recipients,
                enclave_id,
                stage,
                input,
            ),
        )?)
    }

    /// Retry only a definitively rejected, authenticated enclave command.
    /// A pending request may already have executed and must retain its identity.
    /// After this durable reset, the builder must allocate a new inner request
    /// ID as well as the new native command ID while retaining the action attempt.
    pub async fn clear_rejected_command(
        &mut self,
        stage: &str,
        enclave_id: EnclaveId,
    ) -> Result<(), SdkError> {
        let key = format!("{stage}/{}", enclave_id.as_u32());
        let entry = self
            .journal
            .commands
            .get(&key)
            .ok_or_else(|| invalid("No rejected command exists for this stage"))?;
        if !entry
            .outcome
            .as_ref()
            .is_some_and(|outcome| matches!(outcome.response, EnclaveOutcome::Error(_)))
        {
            return Err(invalid("Only a definitive enclave rejection can be reset; pending or successful commands retain their identity"));
        }
        let saved = self.journal.commands.remove(&key).expect("checked entry");
        if let Err(error) = self.checkpoint.save(self.journal).await {
            self.journal.commands.insert(key, saved);
            return Err(error);
        }
        Ok(())
    }

    /// Validate a deposited registration privately before accepting an entry.
    pub async fn validate_registration(
        &mut self,
        participant: &ParticipantRegistrationData,
    ) -> Result<(), SdkError> {
        participant
            .registration_authorization
            .verify(self.manifest, &participant.enclave_encrypted_data)?;
        let enclave = self.registration_enclave(participant)?;
        let manifest = self.manifest.clone();
        let registration = participant.clone();
        let response = self
            .command_once(
                &format!("admit/{}", participant.user_id),
                enclave,
                participant,
                move || {
                    Ok(EnclaveCommand::System(SystemCommand::ValidateRegistration(
                        ValidateRegistrationCommand {
                            authorization_manifest: Box::new(manifest),
                            participant: registration,
                        },
                    )))
                },
            )
            .await?;
        let EnclaveOutcome::System(SystemOutcome::RegistrationValidated(validated)) = response
        else {
            return Err(invalid("Unexpected confidential registration response"));
        };
        if validated.public_key != participant.registration_authorization.context.public_key
            || validated.auth_pubkey != participant.auth_pubkey
        {
            return Err(invalid(
                "Enclave registration result differs from participant consent",
            ));
        }
        Ok(())
    }

    fn registration_enclave(
        &self,
        registration: &ParticipantRegistrationData,
    ) -> Result<EnclaveId, SdkError> {
        let context = &registration.registration_authorization.context;
        let assigned = self
            .recipients
            .user_enclave_assignments
            .get(&registration.user_id)
            .ok_or_else(|| invalid("Registration is outside the approved participant roster"))?;
        let enclave = self
            .enclaves
            .get(assigned)
            .ok_or_else(|| invalid("Missing attested registration recipient"))?;
        if context.user_id != registration.user_id
            || context.enclave_id != *assigned
            || context.enclave_key_epoch != enclave.key_epoch()
            || context.auth_pubkey != registration.auth_pubkey
            || context.require_signing_approval != registration.require_signing_approval
        {
            return Err(invalid(
                "Registration changed its assigned enclave or approval policy",
            ));
        }
        Ok(*assigned)
    }

    /// Restore key custody after enclave restart using the original encrypted
    /// keygen requests. Never reconstruct interrupted secret-nonce rounds.
    pub async fn restore_keygen(
        &mut self,
        registrations: &BTreeMap<UserId, ParticipantRegistrationData>,
    ) -> Result<SignedRoster, SdkError> {
        let route_id = *self
            .journal
            .opaque_route_id
            .get_or_insert_with(Uuid::now_v7);
        let all = self.enclaves.keys().copied().collect::<Vec<_>>();
        let missing = self.missing_keygen_sessions(route_id, &all).await?;
        // Restoring a restart replays journaled keygen commands, so it is only
        // possible once complete_keygen has recorded them. A session with no
        // journaled keygen stage is a first run instead: fall through and let
        // complete_keygen establish it. A partially journaled session still
        // fails below, where the specific missing stage is detected.
        let restorable = self
            .journal
            .commands
            .keys()
            .any(|key| key.starts_with("keygen/"));
        if !missing.is_empty() && restorable {
            let coordinator = self.recipients.user_enclave_assignments
                [&self.manifest.manifest.coordinator_user_id];
            for session in self.journal.signing_batches.keys() {
                let final_key = format!("sign/{session}/final/{}", coordinator.as_u32());
                let completed = self.journal.commands.get(&final_key).is_some_and(|entry| {
                    entry.outcome.as_ref().is_some_and(|outcome| {
                        matches!(
                            &outcome.response,
                            EnclaveOutcome::Musig(MusigOutcome::Signing(
                                SigningOutcome::FinalSignature(_)
                            ))
                        )
                    })
                });
                if !completed {
                    self.journal
                        .aborted_signing_sessions
                        .insert(session.clone());
                }
            }
            for saved in self.journal.commands.values_mut() {
                if missing.contains(&saved.request.envelope().destination_enclave)
                    && matches!(
                        &saved.request.request().command.command,
                        EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::Escrow(command)))
                            if command.context.operation == keymeld_core::escrow::protocol::Operation::Execute
                    )
                {
                    // Execute restores its sealed preparation and binding before
                    // reinstalling effects. Retain Bind/Prepare outputs: repeating
                    // Prepare could otherwise create a different external invoice.
                    JournalEntry::clear_outcome(saved);
                }
            }
            self.checkpoint.save(self.journal).await?;
            // Replay the exact saved keygen commands, keeping their original
            // authenticated results. Newly randomized peer-key ciphertext must
            // not replace a previously committed distribution transcript.
            for stage in ["keygen/init", "keygen/register", "keygen/distribute"] {
                for id in &missing {
                    let key = format!("{stage}/{}", id.as_u32());
                    if !self.journal.commands.contains_key(&key) {
                        if stage == "keygen/distribute" && self.enclaves.len() == 1 {
                            continue;
                        }
                        return Err(invalid("Missing original keygen restoration request"));
                    }
                    self.replay_recorded(stage, *id).await?;
                }
            }
            for id in &missing {
                let enclave = &self.enclaves[id];
                let request = self.transport.prepare(
                    enclave,
                    route_id,
                    Command::new(EnclaveCommand::Musig(MusigCommand::Keygen(
                        KeygenCommand::GetAggregatePublicKey(GetAggregatePublicKeyCommand {
                            keygen_session_id: self.manifest.manifest.keygen_session_id.clone(),
                        }),
                    ))),
                    self.authority,
                    self.reply_key,
                )?;
                let EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::AggregatePublicKey(
                    response,
                ))) = self
                    .transport
                    .execute(enclave, &request, self.reply_key)
                    .await?
                    .response
                else {
                    return Err(invalid("Restored keygen is incomplete"));
                };
                self.verify_roster_from(*id, response, registrations)?;
            }
        }
        self.complete_keygen(registrations).await
    }

    /// Register only the participants present, for a pool that will never fill, so that
    /// each of them can still be refunded.
    ///
    /// Keygen is never completed: no peer keys are distributed and no aggregate key exists.
    /// Each enclave holding a present participant keeps the session registering, and serves
    /// only that participant's unbound escrow permissions, such as a refund signed by their
    /// own key. The roster must include the coordinator and at least one other participant,
    /// and must leave out at least one; the complete roster goes through
    /// [`Self::complete_keygen`].
    ///
    /// Call it again before each use. It sends each enclave its original requests again,
    /// exactly, and nothing new: one that still holds the session answers them without
    /// effect, and one that restarted applies them again. Once registered, the roster cannot
    /// change.
    ///
    /// Save the journal of the first call durably. The enclaves bind the session to the
    /// journal's route, so a later call from a journal that lost those requests starts over on
    /// a new route, and is refused.
    pub async fn register_partial_roster(
        &mut self,
        registrations: &BTreeMap<UserId, ParticipantRegistrationData>,
    ) -> Result<(), SdkError> {
        let authorized: BTreeSet<_> = self
            .manifest
            .manifest
            .participant_verifiers
            .keys()
            .collect();
        let present: BTreeSet<_> = registrations.keys().collect();
        let coordinator = &self.manifest.manifest.coordinator_user_id;
        if !present.is_subset(&authorized) {
            return Err(invalid(
                "Registration is outside the approved participant roster",
            ));
        }
        if present == authorized {
            return Err(invalid(
                "A complete roster completes keygen instead of registering a partial one",
            ));
        }
        if !present.contains(coordinator) || present.len() < 2 {
            return Err(invalid(
                "A partial roster needs the coordinator and at least one other participant",
            ));
        }
        let grouped = self.group_registrations(registrations)?;
        // Check the whole roster against what was sent before, before sending anything.
        let mut restorable = false;
        for enclave_id in self.enclaves.keys().copied().collect::<Vec<_>>() {
            if ["keygen/distribute", "keygen/aggregate"]
                .iter()
                .any(|stage| self.journal.recorded_command(stage, enclave_id).is_some())
            {
                return Err(invalid(
                    "Keygen already ran for the complete roster; restore it instead",
                ));
            }
            let saved = self
                .journal
                .commands
                .get(&format!("keygen/register/{}", enclave_id.as_u32()));
            let expected = grouped
                .get(&enclave_id)
                .map(|local| self.stage_commitment("keygen/register", enclave_id, local))
                .transpose()?;
            match (saved, expected) {
                (None, _) => {}
                (Some(saved), Some(expected)) if saved.input_commitment == expected => {
                    restorable = true;
                }
                _ => return Err(invalid("A registered partial roster cannot change")),
            }
        }
        if restorable {
            // A presence probe can't serve here: an enclave answers it only for a session
            // whose keygen completed. Exact retries need none. An enclave that still holds the
            // session answers them from its reply cache, or skips them as commands it already
            // ran. One that restarted, or was sent only part of them, applies them again.
            for id in grouped.keys().copied().collect::<Vec<_>>() {
                for stage in ["keygen/init", "keygen/register"] {
                    if self.journal.recorded_command(stage, id).is_some() {
                        self.replay_recorded(stage, id).await?;
                    }
                }
            }
        }
        for (enclave_id, local) in &grouped {
            self.init_keygen(*enclave_id).await?;
            // The peer keys are for completing keygen, which a partial roster never does.
            self.register_participants(*enclave_id, local).await?;
        }
        Ok(())
    }

    pub async fn complete_keygen(
        &mut self,
        registrations: &BTreeMap<UserId, ParticipantRegistrationData>,
    ) -> Result<SignedRoster, SdkError> {
        if registrations.keys().collect::<BTreeSet<_>>()
            != self
                .manifest
                .manifest
                .participant_verifiers
                .keys()
                .collect()
        {
            return Err(invalid(
                "Keygen requires the complete authorized registration roster",
            ));
        }
        let grouped = self.group_registrations(registrations)?;
        let coordinator_enclave =
            self.recipients.user_enclave_assignments[&self.manifest.manifest.coordinator_user_id];
        for enclave_id in grouped.keys().copied().collect::<Vec<_>>() {
            self.init_keygen(enclave_id).await?;
        }
        let mut distributed: BTreeMap<EnclaveId, BTreeMap<UserId, String>> = BTreeMap::new();
        for (enclave_id, local) in &grouped {
            for (target, user, key) in self.register_participants(*enclave_id, local).await? {
                distributed.entry(target).or_default().insert(user, key);
            }
        }
        for (enclave_id, keys) in distributed {
            let session = self.manifest.manifest.keygen_session_id.clone();
            let entries: Vec<_> = keys.into_iter().collect();
            let copy = entries.clone();
            let response = self
                .command_once("keygen/distribute", enclave_id, &entries, move || {
                    Ok(EnclaveCommand::Musig(MusigCommand::Keygen(
                        KeygenCommand::DistributeParticipantPublicKeysBatch(
                            DistributeParticipantPublicKeysBatchCommand {
                                keygen_session_id: session,
                                participants_public_keys: copy,
                            },
                        ),
                    )))
                })
                .await?;
            // The batch that completes distribution moves the session to Completed
            // and answers with the aggregate key instead of a bare acknowledgement.
            // Both are successful outcomes; the authoritative roster is fetched and
            // verified separately below, so this response body is not needed here.
            if !matches!(
                response,
                EnclaveOutcome::Musig(MusigOutcome::Keygen(
                    KeygenOutcome::Success | KeygenOutcome::AggregatePublicKey(_)
                ))
            ) {
                return Err(invalid("Unexpected confidential key distribution result"));
            }
        }
        let session = self.manifest.manifest.keygen_session_id.clone();
        let response = self
            .command_once("keygen/aggregate", coordinator_enclave, &(), move || {
                Ok(EnclaveCommand::Musig(MusigCommand::Keygen(
                    KeygenCommand::GetAggregatePublicKey(GetAggregatePublicKeyCommand {
                        keygen_session_id: session,
                    }),
                )))
            })
            .await?;
        let EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::AggregatePublicKey(
            response,
        ))) = response
        else {
            return Err(invalid("Unexpected confidential aggregate-key result"));
        };
        self.verify_roster(response, registrations)
    }

    /// Check each registration against the manifest and its assigned enclave, grouped by
    /// the enclave that holds it.
    fn group_registrations(
        &self,
        registrations: &BTreeMap<UserId, ParticipantRegistrationData>,
    ) -> Result<BTreeMap<EnclaveId, Vec<ParticipantRegistrationData>>, SdkError> {
        let mut grouped: BTreeMap<EnclaveId, Vec<ParticipantRegistrationData>> = BTreeMap::new();
        for (user, registration) in registrations {
            if user != &registration.user_id {
                return Err(invalid("Registration map substituted a participant"));
            }
            registration
                .registration_authorization
                .verify(self.manifest, &registration.enclave_encrypted_data)?;
            grouped
                .entry(self.registration_enclave(registration)?)
                .or_default()
                .push(registration.clone());
        }
        Ok(grouped)
    }

    /// Initialize the keygen session on one enclave, for every participant the manifest
    /// authorized.
    async fn init_keygen(&mut self, enclave_id: EnclaveId) -> Result<(), SdkError> {
        let enclave_keys = self
            .recipients
            .recipient_public_keys
            .iter()
            .map(|(enclave_id, key)| EnclavePublicKeyInfo {
                enclave_id: *enclave_id,
                public_key: hex::encode(key),
            })
            .collect::<Vec<_>>();
        let expected = self
            .manifest
            .manifest
            .participant_verifiers
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let coordinator_enclave =
            self.recipients.user_enclave_assignments[&self.manifest.manifest.coordinator_user_id];
        let manifest = self.manifest.clone();
        let recipients = self.recipients.clone();
        let credentials = self.credentials;
        let key = hex::encode(&self.recipients.recipient_public_keys[&enclave_id]);
        let response = self
            .command_once("keygen/init", enclave_id, &(), move || {
                Ok(EnclaveCommand::Musig(MusigCommand::Keygen(
                    KeygenCommand::InitSession(InitKeygenSessionCommand {
                        keygen_session_id: manifest.manifest.keygen_session_id.clone(),
                        coordinator_encrypted_private_key: None,
                        coordinator_user_id: (enclave_id == coordinator_enclave)
                            .then(|| manifest.manifest.coordinator_user_id.clone()),
                        encrypted_session_secret: Some(
                            credentials.encrypt_secret_for_enclave(&key)?,
                        ),
                        timeout_secs: manifest.manifest.timeout_secs,
                        expected_participant_count: expected.len(),
                        expected_participants: expected,
                        enclave_public_keys: enclave_keys,
                        encrypted_taproot_tweak: manifest.manifest.encrypted_taproot_tweak.clone(),
                        subset_definitions: manifest.manifest.subset_definitions.clone(),
                        recipient_authorization: Box::new(recipients),
                        authorization_manifest: Box::new(manifest),
                    }),
                )))
            })
            .await?;
        match response {
            EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::KeygenInitialized(
                value,
            ))) if value.keygen_session_id == self.manifest.manifest.keygen_session_id => Ok(()),
            EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::Success)) => Ok(()),
            _ => Err(invalid(
                "Unexpected confidential keygen initialization result",
            )),
        }
    }

    /// Register one enclave's participants. Returns the public key it encrypted for each peer
    /// enclave, as `(peer, participant, ciphertext)`.
    async fn register_participants(
        &mut self,
        enclave_id: EnclaveId,
        local: &[ParticipantRegistrationData],
    ) -> Result<Vec<(EnclaveId, UserId, String)>, SdkError> {
        let participants = local.to_vec();
        let copy = participants.clone();
        let session = self.manifest.manifest.keygen_session_id.clone();
        let response = self
            .command_once("keygen/register", enclave_id, &participants, move || {
                Ok(EnclaveCommand::Musig(MusigCommand::Keygen(
                    KeygenCommand::AddParticipantsBatch(AddParticipantsBatchCommand {
                        keygen_session_id: session,
                        participants: copy,
                    }),
                )))
            })
            .await?;
        let EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::ParticipantsAddedBatch(
            response,
        ))) = response
        else {
            return Err(invalid("Unexpected confidential participant batch result"));
        };
        let expected: BTreeSet<_> = local.iter().map(|p| &p.user_id).collect();
        if response.participants.len() != expected.len()
            || response.participants.iter().collect::<BTreeSet<_>>() != expected
            || response.encrypted_public_keys.len() != expected.len()
        {
            return Err(invalid("Enclave changed the registered participant set"));
        }
        let mut seen = BTreeSet::new();
        let mut peer_keys = Vec::new();
        for (user, keys) in response.encrypted_public_keys {
            if !expected.contains(&user) || !seen.insert(user.clone()) {
                return Err(invalid(
                    "Enclave returned duplicate or foreign participant keys",
                ));
            }
            let mut destinations = BTreeSet::new();
            for key in keys {
                if !self.enclaves.contains_key(&key.target_enclave_id)
                    || key.target_enclave_id == enclave_id
                    || !destinations.insert(key.target_enclave_id)
                {
                    return Err(invalid(
                        "Enclave returned an unapproved public-key destination",
                    ));
                }
                peer_keys.push((
                    key.target_enclave_id,
                    user.clone(),
                    key.encrypted_public_key,
                ));
            }
            if destinations.len() != self.enclaves.len().saturating_sub(1) {
                return Err(invalid("Enclave omitted a required public-key recipient"));
            }
        }
        Ok(peer_keys)
    }

    /// Which of `enclaves` do not hold this keygen session, as after a restart. A fresh
    /// read-only challenge prevents a cached presence response from concealing one.
    async fn missing_keygen_sessions(
        &self,
        route_id: Uuid,
        enclaves: &[EnclaveId],
    ) -> Result<BTreeSet<EnclaveId>, SdkError> {
        let mut missing = BTreeSet::new();
        for id in enclaves {
            let enclave = self
                .enclaves
                .get(id)
                .ok_or_else(|| invalid("Unapproved confidential recipient"))?;
            let request = self.transport.prepare(
                enclave,
                route_id,
                Command::new(EnclaveCommand::System(SystemCommand::CheckKeygenSession {
                    keygen_session_id: self.manifest.manifest.keygen_session_id.clone(),
                    recipient_authorization: Box::new(self.recipients.clone()),
                })),
                self.authority,
                self.reply_key,
            )?;
            match self
                .transport
                .execute(enclave, &request, self.reply_key)
                .await?
                .response
            {
                EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(true)) => {}
                EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(false)) => {
                    missing.insert(*id);
                }
                _ => {
                    return Err(invalid(
                        "Cannot authenticate completed confidential keygen state",
                    ))
                }
            }
        }
        Ok(missing)
    }

    /// Send a journaled request again, exactly, and keep the outcome first recorded for it.
    ///
    /// An enclave that restarted and lost the session applies it again. A new outcome would
    /// hold newly randomized ciphertext, so the journal keeps the original.
    async fn replay_recorded(&self, stage: &str, enclave_id: EnclaveId) -> Result<(), SdkError> {
        let saved = self
            .journal
            .commands
            .get(&format!("{stage}/{}", enclave_id.as_u32()))
            .ok_or_else(|| invalid("Missing journaled request to replay"))?;
        let enclave = self
            .enclaves
            .get(&enclave_id)
            .ok_or_else(|| invalid("Unapproved confidential recipient"))?;
        let outcome = self
            .transport
            .execute(enclave, &saved.request, self.reply_key)
            .await?;
        if matches!(outcome.response, EnclaveOutcome::Error(_)) {
            return Err(invalid("Enclave rejected exact keygen restoration"));
        }
        Ok(())
    }

    fn verify_roster(
        &self,
        response: AggregatePublicKeyResponse,
        registrations: &BTreeMap<UserId, ParticipantRegistrationData>,
    ) -> Result<SignedRoster, SdkError> {
        let coordinator =
            self.recipients.user_enclave_assignments[&self.manifest.manifest.coordinator_user_id];
        self.verify_roster_from(coordinator, response, registrations)
    }

    fn verify_roster_from(
        &self,
        coordinator: EnclaveId,
        response: AggregatePublicKeyResponse,
        registrations: &BTreeMap<UserId, ParticipantRegistrationData>,
    ) -> Result<SignedRoster, SdkError> {
        let roster: SignedRoster = serde_json::from_slice(
            &self
                .credentials
                .decrypt(&response.encrypted_roster, ROSTER_CONTEXT)?,
        )?;
        roster.verify(&self.recipients.recipient_public_keys[&coordinator])?;
        roster.verify_registrations(self.manifest)?;
        roster.roster.verify_aggregates()?;
        if response.keygen_session_id != self.manifest.manifest.keygen_session_id
            || response.participant_count != registrations.len()
            || self.credentials.decrypt(
                &response.encrypted_aggregate_public_key,
                "aggregate_public_key",
            )? != roster.roster.aggregate_public_key
            || response.encrypted_subset_aggregates.len()
                != roster.roster.subset_aggregate_keys.len()
        {
            return Err(invalid(
                "Aggregate result differs from the authenticated roster",
            ));
        }
        let tweak: keymeld_core::protocol::TaprootTweak =
            serde_json::from_slice(&self.credentials.decrypt(
                &self.manifest.manifest.encrypted_taproot_tweak,
                "taproot_tweak",
            )?)?;
        if serde_json::to_vec(&tweak)? != serde_json::to_vec(&roster.roster.taproot_tweak)? {
            return Err(invalid("Aggregate result changed the approved tweak"));
        }
        for (user, expected) in registrations {
            let actual = roster
                .roster
                .registrations
                .get(user)
                .ok_or_else(|| invalid("Roster omitted an accepted registration"))?;
            if serde_json::to_vec(actual)?
                != serde_json::to_vec(&expected.registration_authorization)?
            {
                return Err(invalid("Roster changed an accepted registration"));
            }
        }
        for (id, expected) in &roster.roster.subset_aggregate_keys {
            let encrypted = response
                .encrypted_subset_aggregates
                .get(id)
                .ok_or_else(|| invalid("Missing subset aggregate"))?;
            if &self
                .credentials
                .decrypt(encrypted, SUBSET_AGGREGATE_CONTEXT)?
                != expected
            {
                return Err(invalid(
                    "Subset aggregate differs from the authenticated roster",
                ));
            }
        }
        Ok(roster)
    }

    /// Freeze stable ciphertexts and identifiers before escrow preparation.
    pub async fn prepare_signing_batch(
        &mut self,
        session: &SessionId,
        items: &[BatchSigningItem],
    ) -> Result<Vec<EnclaveBatchItem>, SdkError> {
        if items.is_empty() || items.len() > keymeld_core::escrow::MAX_BATCH_ITEMS {
            return Err(invalid("Invalid confidential signing batch size"));
        }
        let unique = items
            .iter()
            .map(BatchSigningItem::id)
            .collect::<BTreeSet<_>>();
        if unique.len() != items.len() || unique.iter().any(Uuid::is_nil) || session.uuid().is_nil()
        {
            return Err(invalid(
                "Signing session and item identifiers must be unique and nonempty",
            ));
        }
        let session_tweak: keymeld_core::protocol::TaprootTweak =
            serde_json::from_slice(&self.credentials.decrypt(
                &self.manifest.manifest.encrypted_taproot_tweak,
                "taproot_tweak",
            )?)?;
        for item in items {
            if let Some(subset) = item.subset_id() {
                if !self
                    .manifest
                    .manifest
                    .subset_definitions
                    .iter()
                    .any(|definition| definition.subset_id == subset)
                    || serde_json::to_vec(item.taproot_tweak())?
                        != serde_json::to_vec(&session_tweak)?
                {
                    return Err(invalid(
                        "Subset item must use its authorized keygen tweak and subset",
                    ));
                }
            }
        }
        let commitment = authorization_digest("confidential-signing-batch-v1", &(session, items))?;
        if let Some(saved) = self.journal.signing_batches.get(session) {
            if saved.input_commitment != commitment {
                return Err(invalid("Signing retry changed its approved batch"));
            }
        } else {
            if self.journal.signing_batches.len() >= MAX_JOURNAL_COMMANDS {
                return Err(invalid("Confidential signing-session limit reached"));
            }
            let batch = items
                .iter()
                .map(|item| {
                    let encrypted_adaptor_configs = match item.mode() {
                        BatchSigningMode::Regular => None,
                        BatchSigningMode::Adaptor { configs } => {
                            keymeld_core::validation::validate_decrypted_adaptor_configs(configs)?;
                            Some(
                                self.credentials
                                    .encrypt(&serde_json::to_vec(configs)?, "adaptor_configs")?,
                            )
                        }
                    };
                    Ok(EnclaveBatchItem {
                        batch_item_id: item.id(),
                        encrypted_message: self
                            .credentials
                            .encrypt(hex::encode(item.message()).as_bytes(), "session_data")?,
                        encrypted_adaptor_configs,
                        encrypted_taproot_tweak: self
                            .credentials
                            .encrypt(&serde_json::to_vec(item.taproot_tweak())?, "session_data")?,
                        subset_id: item.subset_id(),
                    })
                })
                .collect::<Result<Vec<_>, SdkError>>()?;
            self.journal.signing_batches.insert(
                session.clone(),
                Arc::new(SavedBatch {
                    revision: JournalEntryRevision::default(),
                    input_commitment: commitment,
                    items: batch,
                }),
            );
        }
        self.checkpoint.save(self.journal).await?;
        Ok(self.journal.signing_batches[session].items.clone())
    }

    /// Decrypt native results for published batch parsers. The outer response
    /// must already have passed confidential enclave authentication.
    pub fn decrypt_batch_results(
        &self,
        results: &[EnclaveBatchResult],
    ) -> Result<Vec<crate::SignatureResult>, SdkError> {
        decrypt_batch_results(self.credentials, results)
    }

    /// Execute only after every required escrow permit has been installed.
    pub async fn sign_prepared_batch(
        &mut self,
        session: &SessionId,
        timeout_secs: u64,
        approvals: &[ParticipantApproval],
    ) -> Result<Vec<EnclaveBatchResult>, SdkError> {
        let items = self
            .journal
            .signing_batches
            .get(session)
            .ok_or_else(|| invalid("Signing batch was not durably prepared"))?
            .items
            .clone();
        if self.journal.aborted_signing_sessions.contains(session) {
            return Err(invalid("Enclave restart invalidated this unfinished signing round; authorize a fresh signing session"));
        }
        let secret = zeroize::Zeroizing::new(self.authority.export_secret());
        let signing_authorization = SigningAuthorization::sign(
            &secret,
            &self.manifest.manifest.keygen_session_id,
            session,
            timeout_secs,
            &items,
        )?;
        let mut grouped: BTreeMap<EnclaveId, Vec<UserId>> = BTreeMap::new();
        for (user, enclave) in &self.recipients.user_enclave_assignments {
            grouped.entry(*enclave).or_default().push(user.clone());
        }
        let nonce_commands = grouped
            .iter()
            .map(|(enclave_id, users)| {
                (
                    *enclave_id,
                    InitSigningSessionCommand {
                        keygen_session_id: self.manifest.manifest.keygen_session_id.clone(),
                        signing_session_id: session.clone(),
                        signing_authorization: signing_authorization.clone(),
                        user_ids: users.clone(),
                        encrypted_taproot_tweak: self
                            .manifest
                            .manifest
                            .encrypted_taproot_tweak
                            .clone(),
                        expected_participant_count: self.recipients.user_enclave_assignments.len(),
                        approval_signatures: approvals.to_vec(),
                        batch_items: items.clone(),
                    },
                )
            })
            .collect();
        let results = self
            .round_commands(&format!("sign/{session}/nonces"), nonce_commands, |cmd| {
                EnclaveCommand::Musig(MusigCommand::Signing(SigningCommand::InitSession(cmd)))
            })
            .await?;
        let mut nonces = BTreeMap::new();
        for (users, result) in grouped.values().zip(results) {
            let EnclaveOutcome::Musig(MusigOutcome::Signing(SigningOutcome::Nonces(response))) =
                result
            else {
                return Err(invalid("Unexpected confidential nonce-round result"));
            };
            if response.signing_session_id != *session
                || response.keygen_session_id != self.manifest.manifest.keygen_session_id
            {
                return Err(invalid("Nonce round returned another session"));
            }
            collect_peer_values(users, response.nonces, &mut nonces)?;
        }
        let nonces: Vec<_> = nonces.into_iter().collect();
        let partial_commands = grouped
            .keys()
            .map(|enclave_id| {
                (
                    *enclave_id,
                    DistributeNoncesCommand {
                        signing_session_id: session.clone(),
                        nonces: nonces.clone(),
                    },
                )
            })
            .collect();
        let results = self
            .round_commands(
                &format!("sign/{session}/partials"),
                partial_commands,
                |cmd| {
                    EnclaveCommand::Musig(MusigCommand::Signing(SigningCommand::DistributeNonces(
                        cmd,
                    )))
                },
            )
            .await?;
        let mut partials = BTreeMap::new();
        for (users, result) in grouped.values().zip(results) {
            let EnclaveOutcome::Musig(MusigOutcome::Signing(SigningOutcome::PartialSignature(
                response,
            ))) = result
            else {
                return Err(invalid("Unexpected confidential partial-signature result"));
            };
            collect_peer_values(users, response.partial_signatures, &mut partials)?;
        }
        let coordinator =
            self.recipients.user_enclave_assignments[&self.manifest.manifest.coordinator_user_id];
        let cmd = FinalizeSignatureCommand {
            signing_session_id: session.clone(),
            partial_signatures: partials.into_iter().collect(),
        };
        let copy = cmd.clone();
        let result = self
            .command_once(
                &format!("sign/{session}/final"),
                coordinator,
                &cmd,
                move || {
                    Ok(EnclaveCommand::Musig(MusigCommand::Signing(
                        SigningCommand::FinalizeSignature(copy),
                    )))
                },
            )
            .await?;
        let EnclaveOutcome::Musig(MusigOutcome::Signing(SigningOutcome::FinalSignature(response))) =
            result
        else {
            return Err(invalid(
                "Unexpected confidential signature aggregation result",
            ));
        };
        let expected: BTreeSet<_> = items.iter().map(|item| item.batch_item_id).collect();
        if response.signing_session_id != *session
            || response.keygen_session_id != self.manifest.manifest.keygen_session_id
            || response.participant_count != self.recipients.user_enclave_assignments.len()
            || response.batch_results.len() != expected.len()
            || response
                .batch_results
                .iter()
                .map(|item| item.batch_item_id)
                .collect::<BTreeSet<_>>()
                != expected
        {
            return Err(invalid(
                "Final signing result differs from the authorized batch",
            ));
        }
        Ok(response.batch_results)
    }
}

fn collect_peer_values(
    expected: &[UserId],
    values: Vec<(UserId, String)>,
    output: &mut BTreeMap<UserId, String>,
) -> Result<(), SdkError> {
    let expected: BTreeSet<_> = expected.iter().collect();
    if values.len() != expected.len()
        || values.iter().map(|(user, _)| user).collect::<BTreeSet<_>>() != expected
    {
        return Err(invalid(
            "Protocol round omitted or substituted an assigned participant",
        ));
    }
    for (user, value) in values {
        if value.is_empty() || output.insert(user, value).is_some() {
            return Err(invalid(
                "Protocol round returned an empty or duplicate contribution",
            ));
        }
    }
    Ok(())
}

pub fn decrypt_batch_results(
    credentials: &SessionCredentials,
    results: &[EnclaveBatchResult],
) -> Result<Vec<crate::SignatureResult>, SdkError> {
    let mut seen = BTreeSet::new();
    results
        .iter()
        .map(|result| {
            if !seen.insert(result.batch_item_id) {
                return Err(invalid("Duplicate signing result identifier"));
            }
            let signature = result
                .encrypted_final_signature
                .as_ref()
                .map(|ciphertext| credentials.decrypt(ciphertext, "signature"))
                .transpose()?;
            let adaptor_signatures = result
                .encrypted_adaptor_signatures
                .as_ref()
                .map(|ciphertext| {
                    let plaintext = credentials.decrypt(ciphertext, "adaptor_signatures")?;
                    Ok::<_, SdkError>(serde_json::from_slice(&plaintext)?)
                })
                .transpose()?;
            Ok(crate::SignatureResult {
                batch_item_id: result.batch_item_id,
                signature,
                adaptor_signatures,
                error: result.error.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod checkpoint_revision_tests {
    use super::*;
    use keymeld_core::confidential::{ConfidentialRequest, EnclaveEnvelope};

    fn journal() -> ConfidentialJournal {
        let envelope = EnclaveEnvelope {
            transport_version: 1,
            destination_enclave: EnclaveId::new(1),
            opaque_route_id: Uuid::now_v7(),
            correlation_id: "ab".repeat(32),
            ciphertext: "opaque test data".into(),
        };
        let request = ConfidentialRequest {
            header: envelope.header(),
            enclave_public_key: vec![2; 33],
            enclave_key_epoch: 1,
            authority_public_key: vec![3; 33],
            response_public_key: vec![4; 33],
            command: Command::new(EnclaveCommand::System(SystemCommand::Ping)),
            request_nonce: [0; 32],
            signature: vec![0; 64],
        };
        serde_json::from_value(serde_json::json!({
            "commands": {"ping/1": {
                "input_commitment": vec![0; 32],
                "request": {"envelope": envelope, "request": request}, "outcome": null,
            }},
            "signing_batches": {SessionId::new_v7().to_string(): {
                "input_commitment": vec![0; 32], "items": [],
            }},
            "opaque_route_id": null, "aborted_signing_sessions": [],
        }))
        .unwrap()
    }

    #[test]
    fn clones_share_revisions_but_reloads_and_replacements_do_not() {
        let original = journal();
        let clone = original.clone();
        let json = serde_json::to_value(&original).unwrap();
        let restored: ConfidentialJournal = serde_json::from_value(json.clone()).unwrap();
        assert!(!json.to_string().contains("revision"));
        for (collection, key) in [
            ("commands", "ping/1".to_string()),
            (
                "signing_batches",
                original.signing_batches.keys().next().unwrap().to_string(),
            ),
        ] {
            let revision = original.checkpoint_revision(collection, &key).unwrap();
            assert_eq!(
                Some(revision.clone()),
                clone.checkpoint_revision(collection, &key)
            );
            assert_ne!(
                Some(revision),
                restored.checkpoint_revision(collection, &key)
            );
        }
        assert_ne!(
            original.checkpoint_revision("commands", "ping/1"),
            journal().checkpoint_revision("commands", "ping/1")
        );
        assert_eq!(original.checkpoint_revision("commands", "missing"), None);
        assert_eq!(
            original.checkpoint_revision("signing_batches", "invalid"),
            None
        );
        assert_eq!(original.checkpoint_revision("unknown", "ping/1"), None);
        assert_eq!(serde_json::to_value(restored).unwrap(), json);
    }

    #[test]
    fn journal_forks_share_payloads_and_detach_only_changed_entries() {
        let original = journal();
        let mut fork = original.clone();
        let sibling = original.clone();
        let original_json = serde_json::to_value(&original).unwrap();
        assert!(Arc::ptr_eq(
            &original.commands["ping/1"],
            &fork.commands["ping/1"]
        ));
        let batch_id = original.signing_batches.keys().next().unwrap();
        assert!(Arc::ptr_eq(
            &original.signing_batches[batch_id],
            &fork.signing_batches[batch_id]
        ));
        let entry = fork.commands.get_mut("ping/1").unwrap();
        JournalEntry::clear_outcome(entry);
        assert!(Arc::ptr_eq(&original.commands["ping/1"], entry));
        let outcome = Outcome::new(
            entry.request.request().command.clone(),
            EnclaveOutcome::System(SystemOutcome::Pong),
        );
        JournalEntry::record_outcome(entry, &outcome);
        assert!(!Arc::ptr_eq(&original.commands["ping/1"], entry));
        assert!(original
            .command_outcome("ping", EnclaveId::new(1))
            .is_none());
        assert!(fork.command_outcome("ping", EnclaveId::new(1)).is_some());
        let completed = fork.clone();
        JournalEntry::record_outcome(fork.commands.get_mut("ping/1").unwrap(), &outcome);
        assert!(Arc::ptr_eq(
            &completed.commands["ping/1"],
            &fork.commands["ping/1"]
        ));
        JournalEntry::clear_outcome(fork.commands.get_mut("ping/1").unwrap());
        assert!(completed
            .command_outcome("ping", EnclaveId::new(1))
            .is_some());
        assert!(fork.command_outcome("ping", EnclaveId::new(1)).is_none());
        assert_eq!(serde_json::to_value(&sibling).unwrap(), original_json);
        let restored: ConfidentialJournal = serde_json::from_value(original_json.clone()).unwrap();
        assert_eq!(serde_json::to_value(restored).unwrap(), original_json);
    }

    #[test]
    fn outcome_changes_invalidate_only_the_changed_copy() {
        let original = journal();
        let before = original.checkpoint_revision("commands", "ping/1").unwrap();
        let mut modified = original.clone();
        let entry = modified.commands.get_mut("ping/1").unwrap();
        let outcome = Outcome::new(
            entry.request.request().command.clone(),
            EnclaveOutcome::System(SystemOutcome::Pong),
        );
        JournalEntry::clear_outcome(entry);
        assert_eq!(before, entry.revision);
        JournalEntry::record_outcome(entry, &outcome);
        let recorded = entry.revision.clone();
        assert_ne!(before, recorded);
        JournalEntry::record_outcome(entry, &outcome);
        assert_eq!(recorded, entry.revision);
        JournalEntry::clear_outcome(entry);
        assert_ne!(recorded, entry.revision);
        assert_eq!(
            Some(before),
            original.checkpoint_revision("commands", "ping/1")
        );
    }
}

#[cfg(test)]
mod command_response_tests {
    use super::*;
    use keymeld_core::protocol::{EnclaveError, ErrorResponse};
    use std::time::SystemTime;

    fn rejection(error: EnclaveError) -> Outcome {
        Outcome {
            command_id: Uuid::now_v7(),
            created_at: SystemTime::now(),
            completed_at: SystemTime::now(),
            response: EnclaveOutcome::Error(ErrorResponse { error }),
        }
    }

    #[test]
    fn a_busy_enclave_is_retryable_and_never_reads_as_exhausted() {
        let busy =
            ConfidentialSession::command_response(rejection(EnclaveError::EscrowPreparationBusy {
                reason: "shared budget full".into(),
            }))
            .unwrap_err();
        assert!(matches!(busy, SdkError::EscrowPreparationBusy { .. }));
        // Callers that retire work on exhaustion also match this text.
        assert!(!busy.to_string().contains("capacity exhausted"));

        let spent = ConfidentialSession::command_response(rejection(
            EnclaveError::EscrowPreparationExhausted {
                reason: "permission spent".into(),
            },
        ))
        .unwrap_err();
        assert!(matches!(spent, SdkError::EscrowPreparationExhausted { .. }));
    }
}

#[cfg(test)]
mod confidential_session_mutation_tests {
    use super::*;
    use keymeld_core::{
        authorization::{
            ParticipantRoster, RegistrationAuthorization, RegistrationContext,
            SessionAuthorizationManifest,
        },
        confidential::{ConfidentialRequest, ConfidentialResponse, EnclaveEnvelope},
        protocol::{
            EncryptedParticipantPublicKey, FinalSignatureResponse, KeygenInitializedResponse,
            NoncesResponse, PartialSignatureResponse, ParticipantsAddedBatchResponse,
            RegistrationValidatedResponse, SubsetDefinition, TaprootTweak,
        },
        KeyAggContext, PublicKey,
    };
    use secp256k1::SecretKey;

    struct NoopCheckpoint;
    impl ConfidentialCheckpoint for NoopCheckpoint {
        fn save<'a>(&'a self, _journal: &'a ConfidentialJournal) -> CheckpointFuture<'a> {
            Box::pin(async { Ok(()) })
        }
    }

    fn keypair(seed: u8) -> ([u8; 32], SecretKey, Vec<u8>) {
        let bytes = [seed; 32];
        let sk = SecretKey::from_byte_array(bytes).unwrap();
        let pk = sk.public_key(secp256k1::SECP256K1).serialize().to_vec();
        (bytes, sk, pk)
    }

    struct TestFixture {
        manifest: SignedSessionManifest,
        recipients: EnclaveRecipientAuthorization,
        expected_epochs: BTreeMap<EnclaveId, u64>,
        credentials: SessionCredentials,
        authority: AuthorizationCredentials,
        reply_key: AuthorizationCredentials,
        enclave_keys: BTreeMap<EnclaveId, ([u8; 32], SecretKey, Vec<u8>, u64)>,
        registrations: BTreeMap<UserId, ParticipantRegistrationData>,
        users: Vec<UserId>,
        subset_id: Uuid,
    }

    impl TestFixture {
        fn new(two_enclaves: bool) -> Self {
            let session_id = SessionId::new_v7();
            let u1 = UserId::new_v7();
            let u2 = UserId::new_v7();
            let u3 = UserId::new_v7();
            let users = if two_enclaves {
                vec![u1.clone(), u2.clone(), u3.clone()]
            } else {
                vec![u1.clone(), u2.clone()]
            };

            let (auth_bytes, _, auth_pk) = keypair(10);
            let authority = AuthorizationCredentials::from_secret(&auth_bytes).unwrap();
            let reply_key = AuthorizationCredentials::from_secret(&[11; 32]).unwrap();
            let credentials = SessionCredentials::from_session_secret(&[12; 32]).unwrap();

            let mut slot_secrets = BTreeMap::new();
            let mut participant_verifiers = BTreeMap::new();
            for (idx, user) in users.iter().enumerate() {
                let (sk_bytes, _, pk) = keypair(20 + idx as u8);
                slot_secrets.insert(user.clone(), sk_bytes);
                participant_verifiers.insert(user.clone(), pk);
            }

            let subset_id = Uuid::now_v7();
            let subset_def = SubsetDefinition {
                subset_id,
                participants: vec![u1.clone(), u2.clone()],
            };
            let encrypted_tweak = credentials
                .encrypt(
                    &serde_json::to_vec(&TaprootTweak::None).unwrap(),
                    "taproot_tweak",
                )
                .unwrap();

            let manifest_body = SessionAuthorizationManifest {
                keygen_session_id: session_id.clone(),
                coordinator_user_id: u1.clone(),
                creator_pubkey: auth_pk.clone(),
                signing_pubkey: auth_pk,
                session_public_key: credentials.public_key_bytes(),
                participant_verifiers,
                timeout_secs: 300,
                max_signing_sessions: Some(10),
                encrypted_taproot_tweak: encrypted_tweak,
                subset_definitions: vec![subset_def],
                deposit_scope: None,
            };
            let manifest = SignedSessionManifest::sign(manifest_body, &auth_bytes).unwrap();

            let e1 = EnclaveId::new(1);
            let e2 = EnclaveId::new(2);
            let (e1_bytes, e1_sk, e1_pk) = keypair(40);
            let mut enclave_keys = BTreeMap::new();
            enclave_keys.insert(e1, (e1_bytes, e1_sk, e1_pk.clone(), 2));
            let mut recipient_public_keys = BTreeMap::from([(e1, e1_pk)]);
            let mut expected_epochs = BTreeMap::from([(e1, 2u64)]);
            let mut user_enclave_assignments = BTreeMap::from([(u1.clone(), e1), (u2.clone(), e1)]);

            if two_enclaves {
                let (e2_bytes, e2_sk, e2_pk) = keypair(41);
                enclave_keys.insert(e2, (e2_bytes, e2_sk, e2_pk.clone(), 3));
                recipient_public_keys.insert(e2, e2_pk);
                expected_epochs.insert(e2, 3);
                user_enclave_assignments.insert(u3.clone(), e2);
            }

            let recipients = EnclaveRecipientAuthorization::sign(
                &manifest,
                user_enclave_assignments.clone(),
                recipient_public_keys,
                &auth_bytes,
            )
            .unwrap();

            let manifest_hash = manifest.digest().unwrap();
            let mut registrations = BTreeMap::new();
            for (idx, user) in users.iter().enumerate() {
                let (_, _, user_pk) = keypair(60 + idx as u8);
                let (_, _, auth_pub) = keypair(70 + idx as u8);
                let assigned = user_enclave_assignments[user];
                let epoch = expected_epochs[&assigned];
                let ciphertext = hex::encode([0xAA + idx as u8; 32]);
                let ctx = RegistrationContext {
                    keygen_session_id: session_id.clone(),
                    manifest_hash: manifest_hash.clone(),
                    user_id: user.clone(),
                    enclave_id: assigned,
                    enclave_key_epoch: epoch,
                    public_key: user_pk,
                    auth_pubkey: auth_pub.clone(),
                    require_signing_approval: false,
                };
                let reg_auth =
                    RegistrationAuthorization::sign(&slot_secrets[user], ctx, &ciphertext).unwrap();
                registrations.insert(
                    user.clone(),
                    ParticipantRegistrationData {
                        user_id: user.clone(),
                        registration_authorization: reg_auth,
                        enclave_encrypted_data: ciphertext,
                        auth_pubkey: auth_pub,
                        require_signing_approval: false,
                    },
                );
            }

            Self {
                manifest,
                recipients,
                expected_epochs,
                credentials,
                authority,
                reply_key,
                enclave_keys,
                registrations,
                users,
                subset_id,
            }
        }

        fn make_session<'a>(
            &'a self,
            client: &'a KeyMeldClient,
            journal: &'a mut ConfidentialJournal,
            checkpoint: &'a dyn ConfidentialCheckpoint,
        ) -> ConfidentialSession<'a> {
            let enclaves = self
                .enclave_keys
                .iter()
                .map(|(&id, (_, _, pk, epoch))| {
                    (
                        id,
                        PinnedEnclave::dangerous_unattested(id, pk.clone(), *epoch).unwrap(),
                    )
                })
                .collect();
            ConfidentialSession {
                transport: ConfidentialTransport::new(client),
                manifest: &self.manifest,
                recipients: &self.recipients,
                credentials: &self.credentials,
                authority: &self.authority,
                reply_key: &self.reply_key,
                enclaves,
                journal,
                checkpoint,
            }
        }

        fn valid_aggregate_response(
            &self,
            signer_enclave: EnclaveId,
        ) -> AggregatePublicKeyResponse {
            let mut participants = BTreeMap::new();
            let mut regs = BTreeMap::new();
            for (user, reg) in &self.registrations {
                participants.insert(
                    user.clone(),
                    reg.registration_authorization.context.public_key.clone(),
                );
                regs.insert(user.clone(), reg.registration_authorization.clone());
            }
            let agg_for = |pks: Vec<&Vec<u8>>| -> Vec<u8> {
                let mut parsed: Vec<PublicKey> = pks
                    .into_iter()
                    .map(|k| PublicKey::from_slice(k).unwrap())
                    .collect();
                parsed.sort_by_key(|k| k.serialize());
                let ctx = KeyAggContext::new(parsed).unwrap();
                let pk: PublicKey = ctx.aggregated_pubkey();
                pk.serialize().to_vec()
            };
            let aggregate_public_key = agg_for(participants.values().collect());
            let subset_agg = agg_for(vec![
                &participants[&self.users[0]],
                &participants[&self.users[1]],
            ]);
            let roster = ParticipantRoster {
                keygen_session_id: self.manifest.manifest.keygen_session_id.clone(),
                manifest_hash: self.manifest.digest().unwrap(),
                participants,
                registrations: regs,
                aggregate_public_key: aggregate_public_key.clone(),
                subset_aggregate_keys: BTreeMap::from([(self.subset_id, subset_agg.clone())]),
                subset_definitions: self.manifest.manifest.subset_definitions.clone(),
                taproot_tweak: TaprootTweak::None,
            };
            let (enclave_sk_bytes, _, _, _) = &self.enclave_keys[&signer_enclave];
            let signed_roster = SignedRoster::sign(roster, enclave_sk_bytes).unwrap();
            let encrypted_roster = self
                .credentials
                .encrypt(&serde_json::to_vec(&signed_roster).unwrap(), ROSTER_CONTEXT)
                .unwrap();
            let encrypted_aggregate_public_key = self
                .credentials
                .encrypt(&aggregate_public_key, "aggregate_public_key")
                .unwrap();
            let encrypted_subset = self
                .credentials
                .encrypt(&subset_agg, SUBSET_AGGREGATE_CONTEXT)
                .unwrap();
            AggregatePublicKeyResponse {
                keygen_session_id: self.manifest.manifest.keygen_session_id.clone(),
                encrypted_roster,
                encrypted_aggregate_public_key,
                participant_count: self.registrations.len(),
                encrypted_subset_aggregates: BTreeMap::from([(self.subset_id, encrypted_subset)]),
            }
        }

        async fn mock_confidential(
            &self,
            server: &mut mockito::ServerGuard,
            handler: impl Fn(&ConfidentialRequest) -> EnclaveOutcome + Send + Sync + 'static,
        ) -> mockito::Mock {
            let keys: BTreeMap<EnclaveId, ([u8; 32], SecretKey, u64)> = self
                .enclave_keys
                .iter()
                .map(|(&id, (b, sk, _, ep))| (id, (*b, *sk, *ep)))
                .collect();
            server
                .mock("POST", "/api/v1/confidential")
                .expect_at_least(1)
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body_from_request(move |req| {
                    let envelope: EnclaveEnvelope =
                        serde_json::from_slice(req.body().unwrap()).unwrap();
                    let (sk_bytes, sk, epoch) = &keys[&envelope.destination_enclave];
                    let decrypted = ConfidentialRequest::decrypt(&envelope, sk, *epoch).unwrap();
                    let response_outcome = handler(&decrypted);
                    let outcome = Outcome::new(decrypted.command.clone(), response_outcome);
                    let reply =
                        ConfidentialResponse::encrypt(&decrypted, outcome, sk_bytes).unwrap();
                    serde_json::to_vec(&reply).unwrap()
                })
                .create_async()
                .await
        }
    }

    #[test]
    fn journal_and_session_rejection_and_abort_queries() {
        let fixture = TestFixture::new(false);
        let client = KeyMeldClient::builder("http://127.0.0.1", fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();
        let mut journal = ConfidentialJournal::default();
        let aborted = SessionId::new_v7();
        let active = SessionId::new_v7();
        journal.aborted_signing_sessions.insert(aborted.clone());

        assert!(journal.is_signing_aborted(&aborted));
        assert!(!journal.is_signing_aborted(&active));
        assert!(!journal.command_was_rejected("ping", EnclaveId::new(1)));

        {
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            let key = session
                .record_command("ping", EnclaveId::new(1), &(), || {
                    Ok(EnclaveCommand::System(SystemCommand::Ping))
                })
                .unwrap();
            let entry = session.journal.commands.get_mut(&key).unwrap();
            let ok_outcome = Outcome::new(
                entry.request.request().command.clone(),
                EnclaveOutcome::System(SystemOutcome::Pong),
            );
            JournalEntry::record_outcome(entry, &ok_outcome);

            assert!(!session.command_was_rejected("ping", EnclaveId::new(1)));
            assert!(session.is_signing_aborted(&aborted));
            assert!(!session.is_signing_aborted(&active));
        }

        assert!(!journal.command_was_rejected("ping", EnclaveId::new(1)));
    }

    #[tokio::test]
    async fn connect_rejects_each_credential_and_attestation_mismatch() {
        let fixture = TestFixture::new(false);
        let mut server = mockito::Server::new_async().await;
        let e1 = EnclaveId::new(1);
        let (_, _, ref e1_pk, e1_epoch) = fixture.enclave_keys[&e1];

        let client = KeyMeldClient::builder(&server.url(), fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();

        // 1. signing_pubkey != creator_pubkey (authority matches creator_pubkey)
        {
            let (_, _, other_signing_pk) = keypair(90);
            let mut m = fixture.manifest.manifest.clone();
            m.signing_pubkey = other_signing_pk;
            let signed =
                SignedSessionManifest::sign(m, &fixture.authority.export_secret()).unwrap();
            let recipients = EnclaveRecipientAuthorization::sign(
                &signed,
                fixture.recipients.user_enclave_assignments.clone(),
                fixture.recipients.recipient_public_keys.clone(),
                &fixture.authority.export_secret(),
            )
            .unwrap();
            let mut journal = ConfidentialJournal::default();
            assert!(ConfidentialSession::connect(
                &client,
                &signed,
                &recipients,
                &fixture.expected_epochs,
                &fixture.credentials,
                &fixture.authority,
                &fixture.reply_key,
                &mut journal,
                &NoopCheckpoint,
            )
            .await
            .is_err());
        }

        // 2. credentials != manifest.session_public_key
        {
            let wrong_creds = SessionCredentials::from_session_secret(&[99; 32]).unwrap();
            let mut journal = ConfidentialJournal::default();
            assert!(ConfidentialSession::connect(
                &client,
                &fixture.manifest,
                &fixture.recipients,
                &fixture.expected_epochs,
                &wrong_creds,
                &fixture.authority,
                &fixture.reply_key,
                &mut journal,
                &NoopCheckpoint,
            )
            .await
            .is_err());
        }

        // 3. expected_epochs key set != recipients.recipient_public_keys key set
        {
            let wrong_epochs = BTreeMap::from([(e1, e1_epoch), (EnclaveId::new(9), 1)]);
            let mut journal = ConfidentialJournal::default();
            assert!(ConfidentialSession::connect(
                &client,
                &fixture.manifest,
                &fixture.recipients,
                &wrong_epochs,
                &fixture.credentials,
                &fixture.authority,
                &fixture.reply_key,
                &mut journal,
                &NoopCheckpoint,
            )
            .await
            .is_err());
        }

        // 4. Attested enclave returns wrong public key with matching epoch
        {
            let (_, _, wrong_pk) = keypair(91);
            let _m = server
                .mock("GET", "/api/v1/enclaves/1/public-key")
                .match_query(mockito::Matcher::Any)
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(
                    serde_json::to_vec(&crate::types::EnclavePublicKeyResponse {
                        enclave_id: 1,
                        public_key: hex::encode(wrong_pk),
                        attestation_document: String::new(),
                        pcr_measurements: Default::default(),
                        timestamp: 0,
                        healthy: true,
                        key_epoch: e1_epoch,
                    })
                    .unwrap(),
                )
                .create_async()
                .await;
            let mut journal = ConfidentialJournal::default();
            assert!(ConfidentialSession::connect(
                &client,
                &fixture.manifest,
                &fixture.recipients,
                &fixture.expected_epochs,
                &fixture.credentials,
                &fixture.authority,
                &fixture.reply_key,
                &mut journal,
                &NoopCheckpoint,
            )
            .await
            .is_err());
        }

        // 5. Attested enclave returns matching public key with wrong epoch
        {
            let _m = server
                .mock("GET", "/api/v1/enclaves/1/public-key")
                .match_query(mockito::Matcher::Any)
                .with_status(200)
                .with_header("content-type", "application/json")
                .with_body(
                    serde_json::to_vec(&crate::types::EnclavePublicKeyResponse {
                        enclave_id: 1,
                        public_key: hex::encode(e1_pk),
                        attestation_document: String::new(),
                        pcr_measurements: Default::default(),
                        timestamp: 0,
                        healthy: true,
                        key_epoch: e1_epoch + 1,
                    })
                    .unwrap(),
                )
                .create_async()
                .await;
            let mut journal = ConfidentialJournal::default();
            assert!(ConfidentialSession::connect(
                &client,
                &fixture.manifest,
                &fixture.recipients,
                &fixture.expected_epochs,
                &fixture.credentials,
                &fixture.authority,
                &fixture.reply_key,
                &mut journal,
                &NoopCheckpoint,
            )
            .await
            .is_err());
        }
    }

    #[test]
    fn record_command_enforces_stage_length_bounds() {
        let fixture = TestFixture::new(false);
        let client = KeyMeldClient::builder("http://127.0.0.1", fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();
        let mut journal = ConfidentialJournal::default();
        let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
        let e1 = EnclaveId::new(1);

        assert!(session
            .record_command("", e1, &(), || Ok(EnclaveCommand::System(
                SystemCommand::Ping
            )))
            .is_err());
        let max_stage = "a".repeat(256);
        session
            .record_command(&max_stage, e1, &(), || {
                Ok(EnclaveCommand::System(SystemCommand::Ping))
            })
            .unwrap();
        let over_stage = "a".repeat(257);
        assert!(session
            .record_command(&over_stage, e1, &(), || {
                Ok(EnclaveCommand::System(SystemCommand::Ping))
            })
            .is_err());
    }

    #[tokio::test]
    async fn registration_enclave_and_validate_registration_reject_each_mismatch() {
        let fixture = TestFixture::new(false);
        let mut server = mockito::Server::new_async().await;
        let client = KeyMeldClient::builder(&server.url(), fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();

        let base_reg = fixture.registrations[&fixture.users[0]].clone();

        // registration_enclave checks every single context field independently
        {
            let mut journal = ConfidentialJournal::default();
            let session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            assert_eq!(
                session.registration_enclave(&base_reg).unwrap(),
                EnclaveId::new(1)
            );

            let mut wrong_user = base_reg.clone();
            wrong_user.registration_authorization.context.user_id = UserId::new_v7();
            assert!(session.registration_enclave(&wrong_user).is_err());

            let mut wrong_enclave = base_reg.clone();
            wrong_enclave.registration_authorization.context.enclave_id = EnclaveId::new(99);
            assert!(session.registration_enclave(&wrong_enclave).is_err());

            let mut wrong_epoch = base_reg.clone();
            wrong_epoch
                .registration_authorization
                .context
                .enclave_key_epoch = 999;
            assert!(session.registration_enclave(&wrong_epoch).is_err());

            let mut wrong_auth = base_reg.clone();
            wrong_auth.registration_authorization.context.auth_pubkey = vec![0xFF; 33];
            assert!(session.registration_enclave(&wrong_auth).is_err());

            let mut wrong_approval = base_reg.clone();
            wrong_approval
                .registration_authorization
                .context
                .require_signing_approval = !base_reg.require_signing_approval;
            assert!(session.registration_enclave(&wrong_approval).is_err());
        }

        // validate_registration rejects mismatched auth_pubkey even when public_key matches
        {
            let expected_pk = base_reg
                .registration_authorization
                .context
                .public_key
                .clone();
            let _mock = fixture
                .mock_confidential(&mut server, move |_| {
                    EnclaveOutcome::System(SystemOutcome::RegistrationValidated(
                        RegistrationValidatedResponse {
                            public_key: expected_pk.clone(),
                            auth_pubkey: vec![0xEE; 33],
                        },
                    ))
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            assert!(session.validate_registration(&base_reg).await.is_err());
        }

        // validate_registration rejects mismatched public_key even when auth_pubkey matches
        {
            let expected_auth = base_reg.auth_pubkey.clone();
            let _mock = fixture
                .mock_confidential(&mut server, move |_| {
                    EnclaveOutcome::System(SystemOutcome::RegistrationValidated(
                        RegistrationValidatedResponse {
                            public_key: vec![0xDD; 33],
                            auth_pubkey: expected_auth.clone(),
                        },
                    ))
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            assert!(session.validate_registration(&base_reg).await.is_err());
        }
    }

    #[tokio::test]
    async fn restore_keygen_handles_fresh_journal_and_requires_distribute_for_multi_enclave() {
        // 1. Single-enclave fresh journal (restorable == false, missing non-empty):
        //    falls through to complete_keygen and succeeds.
        {
            let fixture = TestFixture::new(false);
            let mut server = mockito::Server::new_async().await;
            let client = KeyMeldClient::builder(&server.url(), fixture.users[0].clone())
                .dangerous_trust_unattested_enclaves()
                .build()
                .unwrap();
            let users = fixture.users.clone();
            let agg_resp = fixture.valid_aggregate_response(EnclaveId::new(1));
            let _mock = fixture
                .mock_confidential(&mut server, move |req| match &req.command.command {
                    EnclaveCommand::System(SystemCommand::CheckKeygenSession { .. }) => {
                        EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(false))
                    }
                    EnclaveCommand::Musig(MusigCommand::Keygen(KeygenCommand::InitSession(_))) => {
                        EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::Success))
                    }
                    EnclaveCommand::Musig(MusigCommand::Keygen(
                        KeygenCommand::AddParticipantsBatch(_),
                    )) => EnclaveOutcome::Musig(MusigOutcome::Keygen(
                        KeygenOutcome::ParticipantsAddedBatch(ParticipantsAddedBatchResponse {
                            participants: users.clone(),
                            encrypted_public_keys: users
                                .iter()
                                .map(|u| (u.clone(), vec![]))
                                .collect(),
                        }),
                    )),
                    EnclaveCommand::Musig(MusigCommand::Keygen(
                        KeygenCommand::GetAggregatePublicKey(_),
                    )) => EnclaveOutcome::Musig(MusigOutcome::Keygen(
                        KeygenOutcome::AggregatePublicKey(agg_resp.clone()),
                    )),
                    other => panic!("unexpected command: {other:?}"),
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            session
                .restore_keygen(&fixture.registrations)
                .await
                .unwrap();
        }

        // 2. Two-enclave journal with init+register recorded but missing distribute:
        //    must error with "Missing original keygen restoration request".
        {
            let fixture = TestFixture::new(true);
            let mut server = mockito::Server::new_async().await;
            let client = KeyMeldClient::builder(&server.url(), fixture.users[0].clone())
                .dangerous_trust_unattested_enclaves()
                .build()
                .unwrap();
            let _mock = fixture
                .mock_confidential(&mut server, |req| match &req.command.command {
                    EnclaveCommand::System(SystemCommand::CheckKeygenSession { .. }) => {
                        let present = req.header.destination_enclave == EnclaveId::new(2);
                        EnclaveOutcome::System(SystemOutcome::KeygenSessionPresent(present))
                    }
                    EnclaveCommand::System(SystemCommand::Ping) => {
                        EnclaveOutcome::System(SystemOutcome::Pong)
                    }
                    other => panic!("unexpected command when distribute is missing: {other:?}"),
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            session
                .record_command("keygen/init", EnclaveId::new(1), &(), || {
                    Ok(EnclaveCommand::System(SystemCommand::Ping))
                })
                .unwrap();
            session
                .record_command("keygen/register", EnclaveId::new(1), &(), || {
                    Ok(EnclaveCommand::System(SystemCommand::Ping))
                })
                .unwrap();
            let err = session
                .restore_keygen(&fixture.registrations)
                .await
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("Missing original keygen restoration request"),
                "unexpected error: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn init_keygen_checks_session_id_and_accepts_success() {
        let fixture = TestFixture::new(false);
        let mut server = mockito::Server::new_async().await;
        let client = KeyMeldClient::builder(&server.url(), fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();

        // Wrong session id in KeygenInitialized must be rejected
        {
            let _mock = fixture
                .mock_confidential(&mut server, |_| {
                    EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::KeygenInitialized(
                        KeygenInitializedResponse {
                            keygen_session_id: SessionId::new_v7(),
                            encrypted_session_secrets: vec![],
                        },
                    )))
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            assert!(session.init_keygen(EnclaveId::new(1)).await.is_err());
        }

        // KeygenOutcome::Success must be accepted
        {
            let _mock = fixture
                .mock_confidential(&mut server, |_| {
                    EnclaveOutcome::Musig(MusigOutcome::Keygen(KeygenOutcome::Success))
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            session.init_keygen(EnclaveId::new(1)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn register_participants_rejects_each_malformed_response() {
        let fixture = TestFixture::new(true);
        let u1 = fixture.users[0].clone();
        let u2 = fixture.users[1].clone();
        let u3 = fixture.users[2].clone();
        let e1 = EnclaveId::new(1);
        let e2 = EnclaveId::new(2);
        let local = vec![
            fixture.registrations[&u1].clone(),
            fixture.registrations[&u2].clone(),
        ];

        let peer_key = |target: EnclaveId| EncryptedParticipantPublicKey {
            target_enclave_id: target,
            encrypted_public_key: "deadbeef".into(),
        };

        let cases = vec![
            // Same len as expected, wrong participant set
            ParticipantsAddedBatchResponse {
                participants: vec![u1.clone(), u1.clone()],
                encrypted_public_keys: vec![
                    (u1.clone(), vec![peer_key(e2)]),
                    (u2.clone(), vec![peer_key(e2)]),
                ],
            },
            // Exact participants, wrong encrypted_public_keys len
            ParticipantsAddedBatchResponse {
                participants: vec![u1.clone(), u2.clone()],
                encrypted_public_keys: vec![(u1.clone(), vec![peer_key(e2)])],
            },
            // Duplicate user inside encrypted_public_keys (both in expected)
            ParticipantsAddedBatchResponse {
                participants: vec![u1.clone(), u2.clone()],
                encrypted_public_keys: vec![
                    (u1.clone(), vec![peer_key(e2)]),
                    (u1.clone(), vec![peer_key(e2)]),
                ],
            },
            // Foreign user inside encrypted_public_keys (no duplicates)
            ParticipantsAddedBatchResponse {
                participants: vec![u1.clone(), u2.clone()],
                encrypted_public_keys: vec![
                    (u3.clone(), vec![peer_key(e2)]),
                    (u2.clone(), vec![peer_key(e2)]),
                ],
            },
            // Self-targeted destination (known enclave, equals enclave_id)
            ParticipantsAddedBatchResponse {
                participants: vec![u1.clone(), u2.clone()],
                encrypted_public_keys: vec![
                    (u1.clone(), vec![peer_key(e1)]),
                    (u2.clone(), vec![peer_key(e2)]),
                ],
            },
            // Unknown destination (not in self.enclaves, != enclave_id)
            ParticipantsAddedBatchResponse {
                participants: vec![u1.clone(), u2.clone()],
                encrypted_public_keys: vec![
                    (u1.clone(), vec![peer_key(EnclaveId::new(99))]),
                    (u2.clone(), vec![peer_key(e2)]),
                ],
            },
        ];

        for bad_response in cases {
            let mut server = mockito::Server::new_async().await;
            let client = KeyMeldClient::builder(&server.url(), u1.clone())
                .dangerous_trust_unattested_enclaves()
                .build()
                .unwrap();
            let resp = bad_response.clone();
            let _mock = fixture
                .mock_confidential(&mut server, move |_| {
                    EnclaveOutcome::Musig(MusigOutcome::Keygen(
                        KeygenOutcome::ParticipantsAddedBatch(resp.clone()),
                    ))
                })
                .await;
            let mut journal = ConfidentialJournal::default();
            let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
            assert!(session.register_participants(e1, &local).await.is_err());
        }
    }

    #[test]
    fn verify_roster_from_checks_every_field_and_subset_aggregate() {
        let fixture = TestFixture::new(false);
        let client = KeyMeldClient::builder("http://127.0.0.1", fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();
        let mut journal = ConfidentialJournal::default();
        let session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
        let e1 = EnclaveId::new(1);
        let valid = fixture.valid_aggregate_response(e1);

        session
            .verify_roster_from(e1, valid.clone(), &fixture.registrations)
            .unwrap();

        let mut bad_session = valid.clone();
        bad_session.keygen_session_id = SessionId::new_v7();
        assert!(session
            .verify_roster_from(e1, bad_session, &fixture.registrations)
            .is_err());

        let mut bad_count = valid.clone();
        bad_count.participant_count += 1;
        assert!(session
            .verify_roster_from(e1, bad_count, &fixture.registrations)
            .is_err());

        let mut bad_agg = valid.clone();
        bad_agg.encrypted_aggregate_public_key = fixture
            .credentials
            .encrypt(&[9u8; 33], "aggregate_public_key")
            .unwrap();
        assert!(session
            .verify_roster_from(e1, bad_agg, &fixture.registrations)
            .is_err());

        let mut extra_subset = valid.clone();
        extra_subset.encrypted_subset_aggregates.insert(
            Uuid::now_v7(),
            fixture
                .credentials
                .encrypt(&[8u8; 33], SUBSET_AGGREGATE_CONTEXT)
                .unwrap(),
        );
        assert!(session
            .verify_roster_from(e1, extra_subset, &fixture.registrations)
            .is_err());

        let mut bad_subset_val = valid;
        bad_subset_val.encrypted_subset_aggregates.insert(
            fixture.subset_id,
            fixture
                .credentials
                .encrypt(&[7u8; 33], SUBSET_AGGREGATE_CONTEXT)
                .unwrap(),
        );
        assert!(session
            .verify_roster_from(e1, bad_subset_val, &fixture.registrations)
            .is_err());
    }

    #[tokio::test]
    async fn prepare_signing_batch_enforces_size_ids_and_subset_tweaks() {
        let fixture = TestFixture::new(false);
        let client = KeyMeldClient::builder("http://127.0.0.1", fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();
        let mut journal = ConfidentialJournal::default();
        let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
        let signing_id = SessionId::new_v7();

        // Empty batch rejected
        assert!(session
            .prepare_signing_batch(&signing_id, &[])
            .await
            .is_err());

        // Exact MAX_BATCH_ITEMS accepted
        let max_items: Vec<BatchSigningItem> = (0..keymeld_core::escrow::MAX_BATCH_ITEMS)
            .map(|_| BatchSigningItem::new([1; 32]))
            .collect();
        let prepared = session
            .prepare_signing_batch(&SessionId::new_v7(), &max_items)
            .await
            .unwrap();
        assert_eq!(prepared.len(), keymeld_core::escrow::MAX_BATCH_ITEMS);

        // MAX_BATCH_ITEMS + 1 rejected
        let mut over_max = max_items;
        over_max.push(BatchSigningItem::new([1; 32]));
        assert!(session
            .prepare_signing_batch(&SessionId::new_v7(), &over_max)
            .await
            .is_err());

        // Duplicate item IDs rejected
        let item = BatchSigningItem::new([2; 32]);
        assert!(session
            .prepare_signing_batch(&SessionId::new_v7(), &[item.clone(), item])
            .await
            .is_err());

        // Nil item ID rejected
        let nil_item = BatchSigningItem::new([3; 32]).with_id(Uuid::nil());
        assert!(session
            .prepare_signing_batch(&SessionId::new_v7(), &[nil_item])
            .await
            .is_err());

        // Nil signing session ID rejected
        let nil_session = SessionId::parse(Uuid::nil().to_string()).unwrap();
        assert!(session
            .prepare_signing_batch(&nil_session, &[BatchSigningItem::new([4; 32])])
            .await
            .is_err());

        // Authorized subset with matching tweak accepted
        let valid_subset_item = BatchSigningItem::new([5; 32]).with_subset(fixture.subset_id);
        session
            .prepare_signing_batch(&SessionId::new_v7(), &[valid_subset_item])
            .await
            .unwrap();

        // Unknown subset with matching tweak rejected
        let unknown_subset_item = BatchSigningItem::new([6; 32]).with_subset(Uuid::now_v7());
        assert!(session
            .prepare_signing_batch(&SessionId::new_v7(), &[unknown_subset_item])
            .await
            .is_err());

        // Authorized subset with different tweak rejected
        let wrong_tweak_item = BatchSigningItem::new([7; 32])
            .with_subset(fixture.subset_id)
            .with_tweak(TaprootTweak::PlainTweak { tweak: [9; 32] });
        assert!(session
            .prepare_signing_batch(&SessionId::new_v7(), &[wrong_tweak_item])
            .await
            .is_err());
    }

    #[test]
    fn decrypt_batch_results_roundtrips_and_rejects_duplicates() {
        let fixture = TestFixture::new(false);
        let client = KeyMeldClient::builder("http://127.0.0.1", fixture.users[0].clone())
            .dangerous_trust_unattested_enclaves()
            .build()
            .unwrap();
        let mut journal = ConfidentialJournal::default();
        let session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);

        let item_id = Uuid::now_v7();
        let sig_bytes = vec![0x5Au8; 64];
        let enc_sig = fixture
            .credentials
            .encrypt(&sig_bytes, "signature")
            .unwrap();
        let result = EnclaveBatchResult {
            batch_item_id: item_id,
            encrypted_final_signature: Some(enc_sig),
            encrypted_adaptor_signatures: None,
            error: None,
        };

        let via_fn =
            decrypt_batch_results(&fixture.credentials, std::slice::from_ref(&result)).unwrap();
        assert_eq!(via_fn.len(), 1);
        assert_eq!(via_fn[0].batch_item_id, item_id);
        assert_eq!(via_fn[0].signature.as_deref(), Some(sig_bytes.as_slice()));

        let via_session = session
            .decrypt_batch_results(std::slice::from_ref(&result))
            .unwrap();
        assert_eq!(via_session.len(), 1);
        assert_eq!(
            via_session[0].signature.as_deref(),
            Some(sig_bytes.as_slice())
        );

        // Duplicate batch_item_id rejected
        assert!(decrypt_batch_results(&fixture.credentials, &[result.clone(), result]).is_err());
    }

    #[tokio::test]
    async fn collect_peer_values_and_sign_prepared_batch_validate_responses() {
        let fixture = TestFixture::new(false);
        let u1 = fixture.users[0].clone();
        let u2 = fixture.users[1].clone();

        // collect_peer_values checks both length and participant set
        let mut out = BTreeMap::new();
        collect_peer_values(
            &[u1.clone(), u2.clone()],
            vec![(u1.clone(), "a".into()), (u2.clone(), "b".into())],
            &mut out,
        )
        .unwrap();
        assert_eq!(out.len(), 2);

        assert!(collect_peer_values(
            &[u1.clone(), u2.clone()],
            vec![(u1.clone(), "a".into())],
            &mut BTreeMap::new(),
        )
        .is_err());
        assert!(collect_peer_values(
            &[u1.clone(), u2.clone()],
            vec![(u1.clone(), "a".into()), (u1.clone(), "b".into())],
            &mut BTreeMap::new(),
        )
        .is_err());

        // Helper to run sign_prepared_batch against a custom mock responder
        type FinalResponseBuilder =
            Box<dyn Fn(&SessionId, &SessionId, Uuid) -> FinalSignatureResponse + Send + Sync>;
        let run_sign = |nonce_keygen_override: Option<SessionId>,
                        nonce_signing_override: Option<SessionId>,
                        final_override: Option<FinalResponseBuilder>| {
            let fixture = TestFixture::new(false);
            async move {
                let mut server = mockito::Server::new_async().await;
                let client = KeyMeldClient::builder(&server.url(), fixture.users[0].clone())
                    .dangerous_trust_unattested_enclaves()
                    .build()
                    .unwrap();
                let signing_id = SessionId::new_v7();
                let keygen_id = fixture.manifest.manifest.keygen_session_id.clone();
                let batch_item = BatchSigningItem::new([0x33; 32]);
                let batch_item_id = batch_item.id();
                let users = fixture.users.clone();
                let signing_id_for_mock = signing_id.clone();
                let keygen_id_for_mock = keygen_id.clone();

                let _mock = fixture
                    .mock_confidential(&mut server, move |req| match &req.command.command {
                        EnclaveCommand::Musig(MusigCommand::Signing(
                            SigningCommand::InitSession(_),
                        )) => EnclaveOutcome::Musig(MusigOutcome::Signing(SigningOutcome::Nonces(
                            NoncesResponse {
                                signing_session_id: nonce_signing_override
                                    .clone()
                                    .unwrap_or_else(|| signing_id_for_mock.clone()),
                                keygen_session_id: nonce_keygen_override
                                    .clone()
                                    .unwrap_or_else(|| keygen_id_for_mock.clone()),
                                nonces: users.iter().map(|u| (u.clone(), "aa".into())).collect(),
                            },
                        ))),
                        EnclaveCommand::Musig(MusigCommand::Signing(
                            SigningCommand::DistributeNonces(_),
                        )) => EnclaveOutcome::Musig(MusigOutcome::Signing(
                            SigningOutcome::PartialSignature(PartialSignatureResponse {
                                partial_signatures: users
                                    .iter()
                                    .map(|u| (u.clone(), "bb".into()))
                                    .collect(),
                            }),
                        )),
                        EnclaveCommand::Musig(MusigCommand::Signing(
                            SigningCommand::FinalizeSignature(_),
                        )) => {
                            let resp = match &final_override {
                                Some(f) => {
                                    f(&signing_id_for_mock, &keygen_id_for_mock, batch_item_id)
                                }
                                None => FinalSignatureResponse {
                                    signing_session_id: signing_id_for_mock.clone(),
                                    keygen_session_id: keygen_id_for_mock.clone(),
                                    participant_count: users.len(),
                                    batch_results: vec![EnclaveBatchResult {
                                        batch_item_id,
                                        encrypted_final_signature: Some("cc".into()),
                                        encrypted_adaptor_signatures: None,
                                        error: None,
                                    }],
                                },
                            };
                            EnclaveOutcome::Musig(MusigOutcome::Signing(
                                SigningOutcome::FinalSignature(resp),
                            ))
                        }
                        other => panic!("unexpected signing command: {other:?}"),
                    })
                    .await;

                let mut journal = ConfidentialJournal::default();
                let mut session = fixture.make_session(&client, &mut journal, &NoopCheckpoint);
                session
                    .prepare_signing_batch(&signing_id, &[batch_item])
                    .await
                    .unwrap();
                session.sign_prepared_batch(&signing_id, 60, &[]).await
            }
        };

        // Valid signing succeeds
        assert_eq!(run_sign(None, None, None).await.unwrap().len(), 1);

        // Nonce response: wrong keygen_session_id rejected; wrong signing_session_id rejected
        assert!(run_sign(Some(SessionId::new_v7()), None, None)
            .await
            .is_err());
        assert!(run_sign(None, Some(SessionId::new_v7()), None)
            .await
            .is_err());

        // Final response: wrong signing_session_id
        assert!(run_sign(
            None,
            None,
            Some(Box::new(|_, kg, item| FinalSignatureResponse {
                signing_session_id: SessionId::new_v7(),
                keygen_session_id: kg.clone(),
                participant_count: 2,
                batch_results: vec![EnclaveBatchResult {
                    batch_item_id: item,
                    encrypted_final_signature: Some("cc".into()),
                    encrypted_adaptor_signatures: None,
                    error: None,
                }],
            })),
        )
        .await
        .is_err());

        // Final response: wrong keygen_session_id
        assert!(run_sign(
            None,
            None,
            Some(Box::new(|sg, _, item| FinalSignatureResponse {
                signing_session_id: sg.clone(),
                keygen_session_id: SessionId::new_v7(),
                participant_count: 2,
                batch_results: vec![EnclaveBatchResult {
                    batch_item_id: item,
                    encrypted_final_signature: Some("cc".into()),
                    encrypted_adaptor_signatures: None,
                    error: None,
                }],
            })),
        )
        .await
        .is_err());

        // Final response: wrong participant_count
        assert!(run_sign(
            None,
            None,
            Some(Box::new(|sg, kg, item| FinalSignatureResponse {
                signing_session_id: sg.clone(),
                keygen_session_id: kg.clone(),
                participant_count: 99,
                batch_results: vec![EnclaveBatchResult {
                    batch_item_id: item,
                    encrypted_final_signature: Some("cc".into()),
                    encrypted_adaptor_signatures: None,
                    error: None,
                }],
            })),
        )
        .await
        .is_err());

        // Final response: duplicate batch_results entry (len != expected, set == expected)
        assert!(run_sign(
            None,
            None,
            Some(Box::new(|sg, kg, item| FinalSignatureResponse {
                signing_session_id: sg.clone(),
                keygen_session_id: kg.clone(),
                participant_count: 2,
                batch_results: vec![
                    EnclaveBatchResult {
                        batch_item_id: item,
                        encrypted_final_signature: Some("cc".into()),
                        encrypted_adaptor_signatures: None,
                        error: None,
                    },
                    EnclaveBatchResult {
                        batch_item_id: item,
                        encrypted_final_signature: Some("cc".into()),
                        encrypted_adaptor_signatures: None,
                        error: None,
                    },
                ],
            })),
        )
        .await
        .is_err());

        // Final response: substituted batch_item_id (len == expected, set != expected)
        assert!(run_sign(
            None,
            None,
            Some(Box::new(|sg, kg, _| FinalSignatureResponse {
                signing_session_id: sg.clone(),
                keygen_session_id: kg.clone(),
                participant_count: 2,
                batch_results: vec![EnclaveBatchResult {
                    batch_item_id: Uuid::now_v7(),
                    encrypted_final_signature: Some("cc".into()),
                    encrypted_adaptor_signatures: None,
                    error: None,
                }],
            })),
        )
        .await
        .is_err());
    }
}
