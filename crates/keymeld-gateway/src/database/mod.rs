//! Gateway SQLite persistence facade backed by `sole-writer`.
//!
//! All SQL queries live in pure store modules under [`store`] with zero queue or
//! `sole-writer` imports. This module owns the [`sole_writer::Database`] handle,
//! writer lifecycle ([`DatabaseWriter`]), bounded admission / retry policies, and
//! transactional `#[sole_writer::write]` wiring.

mod models;
mod store;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod writer_tests;

pub use models::*;

use crate::{
    config::DatabaseConfig,
    errors::ApiError,
    metrics::Metrics,
    session::{keygen::KeygenSessionStatus, signing::SigningSessionStatus, types::ParticipantData},
};
use anyhow::{Context, Result};
use keymeld_core::{
    authorization::ParticipantApproval,
    identifiers::{EnclaveId, KeyId, SessionId, UserId},
    protocol::{KeygenStatusKind, SigningStatusKind},
};
use keymeld_sdk::{
    CreateSigningSessionRequest, InitializeKeygenSessionRequest, RegisterKeygenParticipantRequest,
    ReserveKeygenSessionRequest,
};
use std::{fmt, future::Future, sync::Arc, time::Duration};
use store::{EnclaveStore, RequestAuthStore, SessionStore, UserKeyStore};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const WRITE_QUEUE_CAPACITY: usize = 1024;

pub struct DatabaseWriter {
    inner: Option<sole_writer::Writer>,
    closing: CancellationToken,
}

impl fmt::Debug for DatabaseWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseWriter")
            .field("running", &self.inner.is_some())
            .field("closing", &self.closing.is_cancelled())
            .finish()
    }
}

impl DatabaseWriter {
    /// The process owner must supervise this task and signal it only after
    /// request handlers and background producers have drained.
    pub async fn run(mut self, shutdown: CancellationToken) -> Result<()> {
        let inner = self
            .inner
            .take()
            .expect("DatabaseWriter::run must only be called once");
        let run = inner.run(self.closing.clone());
        tokio::pin!(run);
        let result = tokio::select! {
            biased;
            result = &mut run => result,
            () = shutdown.cancelled() => {
                self.closing.cancel();
                run.await
            }
        };
        self.closing.cancel();
        result
    }

    #[cfg(test)]
    pub(crate) async fn abort_for_test(mut self) {
        self.closing.cancel();
        if let Some(inner) = self.inner.take() {
            inner.abort_for_test().await;
        }
    }
}

impl Drop for DatabaseWriter {
    fn drop(&mut self) {
        self.closing.cancel();
    }
}

#[derive(Clone)]
pub struct Database {
    // Request handlers can only read via `db.readers()`; the sole writer task
    // owns the single writable connection. Clones share bounded admission.
    db: sole_writer::Database,
    path: String,
    closing: CancellationToken,
    waiting_timeout: Duration,
    sessions: SessionStore,
    enclaves: EnclaveStore,
    keys: UserKeyStore,
    request_auth: RequestAuthStore,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Database")
            .field("path", &self.path)
            .field("closing", &self.closing.is_cancelled())
            .finish()
    }
}

impl Database {
    pub async fn open(config: &DatabaseConfig) -> Result<(Self, DatabaseWriter)> {
        Self::open_with_capacity(config, WRITE_QUEUE_CAPACITY).await
    }

    async fn open_with_capacity(
        config: &DatabaseConfig,
        capacity: usize,
    ) -> Result<(Self, DatabaseWriter)> {
        anyhow::ensure!(
            capacity > 0,
            "Database write queue capacity must be positive"
        );
        anyhow::ensure!(
            config.max_connections > 0,
            "Database read pool size must be positive"
        );
        anyhow::ensure!(
            config.connection_timeout_secs > 0,
            "Database connection timeout must be positive"
        );
        let queue_wait = Duration::from_secs(config.connection_timeout_secs);
        anyhow::ensure!(
            tokio::time::Instant::now()
                .checked_add(queue_wait)
                .is_some(),
            "Database connection timeout must fit the monotonic clock"
        );
        if config.enable_wal_mode == Some(false) {
            warn!(
                "database.enable_wal_mode=false is ignored because sole-writer always uses SQLite WAL mode"
            );
        }

        let options = sole_writer::OpenOptions::new(&config.path, capacity)
            .reader_max_connections(config.max_connections)
            .lock_wait(sole_writer::DEFAULT_LOCK_WAIT)
            .health_wait(sole_writer::DEFAULT_HEALTH_WAIT)
            .queue_wait(queue_wait);
        let observer: Arc<dyn sole_writer::WriterObserver> = Arc::new(Metrics);

        let (db, writer) = sole_writer::Database::open(
            options,
            async |connection| store::initialize_writer_connection(connection).await,
            observer,
        )
        .await
        .context("Failed to initialize database")?;

        let closing = CancellationToken::new();
        let writer = DatabaseWriter {
            inner: Some(writer),
            closing: closing.clone(),
        };
        let database = Self {
            db,
            path: config.path.clone(),
            closing,
            waiting_timeout: queue_wait,
            sessions: SessionStore,
            enclaves: EnclaveStore,
            keys: UserKeyStore,
            request_auth: RequestAuthStore,
        };

        info!("Database initialized successfully at: {}", config.path);

        Ok((database, writer))
    }

    // Compatibility for unit fixtures that do not exercise process lifecycle.
    // With no retained Database clone, the command channel closes and the
    // writer drains and closes its connections. Production owns run() itself.
    #[cfg(test)]
    pub(crate) async fn new(config: &DatabaseConfig) -> Result<Self> {
        let (database, writer) = Self::open(config).await?;
        let shutdown = CancellationToken::new();
        tokio::spawn(async move {
            let _ = writer.run(shutdown).await;
        });
        Ok(database)
    }

    pub fn stop_readiness(&self) {
        self.db.stop_readiness();
    }

    pub async fn is_ready(&self) -> bool {
        !self.closing.is_cancelled() && self.db.is_ready().await
    }

    #[cfg(test)]
    pub(crate) fn mutations_for_test(&self) -> &sole_writer::MutationSender {
        self.db.mutations()
    }

    fn ensure_open(&self) -> Result<(), ApiError> {
        if self.closing.is_cancelled() {
            sole_writer::WriterObserver::on_outcome(&Metrics, sole_writer::WriteOutcome::Rejected);
            return Err(ApiError::DatabaseUnavailable);
        }
        Ok(())
    }

    #[cfg(test)]
    async fn execute<T, F>(&self, operation: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(
                &'a mut sqlx::SqliteConnection,
                time::OffsetDateTime,
            ) -> futures::future::BoxFuture<'a, Result<T, ApiError>>
            + Send
            + 'static,
    {
        self.ensure_open()?;
        self.db.write(operation).await
    }

    // Coordinator and KMS archival work is already bounded and may have changed
    // enclave state. Retry temporary queue-full rejections while the writer is
    // open so backpressure retains its result and any session lease until
    // persisted, while failing fast once writer shutdown starts.
    async fn retry_while_open<T, F, Fut>(&self, mut attempt: F) -> Result<T, ApiError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, ApiError>>,
    {
        let mut backoff = Duration::from_millis(5);
        let deadline = tokio::time::Instant::now().checked_add(self.waiting_timeout);
        let mut first_attempt = true;
        loop {
            if self.closing.is_cancelled() {
                if first_attempt {
                    sole_writer::WriterObserver::on_outcome(
                        &Metrics,
                        sole_writer::WriteOutcome::Rejected,
                    );
                }
                return Err(ApiError::DatabaseUnavailable);
            }
            if !first_attempt {
                if let Some(deadline) = deadline {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(ApiError::DatabaseUnavailable);
                    }
                }
            }
            first_attempt = false;
            match attempt().await {
                Err(ApiError::DatabaseUnavailable) if !self.closing.is_cancelled() => {
                    let sleep_for = match deadline {
                        Some(deadline) => {
                            let now = tokio::time::Instant::now();
                            let Some(remaining) = deadline.checked_duration_since(now) else {
                                return Err(ApiError::DatabaseUnavailable);
                            };
                            if remaining.is_zero() {
                                return Err(ApiError::DatabaseUnavailable);
                            }
                            backoff.min(remaining)
                        }
                        None => backoff,
                    };
                    tokio::select! {
                        biased;
                        () = self.closing.cancelled() => return Err(ApiError::DatabaseUnavailable),
                        () = tokio::time::sleep(sleep_for) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_millis(50));
                }
                result => return result,
            }
        }
    }

    pub async fn get_stats(&self) -> Result<DatabaseStats, ApiError> {
        self.sessions.get_stats(self.db.readers(), &self.path).await
    }

    pub async fn health_check(&self) -> Result<(), ApiError> {
        if !self.is_ready().await {
            return Err(ApiError::DatabaseUnavailable);
        }
        Ok(())
    }

    /// Verify SQLite page structure integrity via `PRAGMA quick_check`.
    /// Kept off hot/unauthenticated health probes so it cannot amplify load or
    /// compete with readiness probes when the read pool is saturated.
    pub async fn integrity_check(&self) -> Result<(), ApiError> {
        store::check_integrity(self.db.readers()).await
    }

    // -------------------------------------------------------------------------
    // Request authentication replay nonces
    // -------------------------------------------------------------------------

    /// Atomically consume a verified proof. A persistent unique constraint is the
    /// replay authority; an in-memory cache is only an optimization.
    pub(crate) async fn claim_request_auth_nonce(
        &self,
        nonce_key: String,
        timestamp: u64,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.claim_request_auth_nonce_tx(nonce_key, timestamp).await
    }

    #[sole_writer::write(conn, now)]
    async fn claim_request_auth_nonce_tx(
        &self,
        nonce_key: String,
        timestamp: u64,
    ) -> Result<(), ApiError> {
        self.request_auth
            .claim_nonce(conn, &nonce_key, timestamp, now)
            .await
    }

    // -------------------------------------------------------------------------
    // Keygen & signing sessions
    // -------------------------------------------------------------------------

    pub async fn cleanup_expired_keygen_sessions(&self) -> Result<usize, ApiError> {
        self.ensure_open()?;
        self.cleanup_expired_keygen_sessions_tx().await
    }

    #[sole_writer::write(conn, now)]
    async fn cleanup_expired_keygen_sessions_tx(&self) -> Result<usize, ApiError> {
        self.sessions.cleanup_expired_keygen(conn, now).await
    }

    pub async fn cleanup_old_completed_keygen_sessions(
        &self,
        retention_hours: u64,
    ) -> Result<usize, ApiError> {
        self.ensure_open()?;
        self.cleanup_old_completed_keygen_sessions_tx(retention_hours)
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn cleanup_old_completed_keygen_sessions_tx(
        &self,
        retention_hours: u64,
    ) -> Result<usize, ApiError> {
        self.sessions
            .cleanup_old_completed_keygen(conn, retention_hours, now)
            .await
    }

    pub async fn cleanup_expired_signing_sessions(&self) -> Result<usize, ApiError> {
        self.ensure_open()?;
        self.cleanup_expired_signing_sessions_tx().await
    }

    #[sole_writer::write(conn, now)]
    async fn cleanup_expired_signing_sessions_tx(&self) -> Result<usize, ApiError> {
        self.sessions.cleanup_expired_signing(conn, now).await
    }

    pub async fn cleanup_old_completed_signing_sessions(
        &self,
        retention_hours: u64,
    ) -> Result<usize, ApiError> {
        self.ensure_open()?;
        self.cleanup_old_completed_signing_sessions_tx(retention_hours)
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn cleanup_old_completed_signing_sessions_tx(
        &self,
        retention_hours: u64,
    ) -> Result<usize, ApiError> {
        self.sessions
            .cleanup_old_completed_signing(conn, retention_hours, now)
            .await
    }

    pub async fn count_signing_sessions_for_keygen(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        self.sessions
            .count_signing_for_keygen(self.db.readers(), keygen_session_id)
            .await
    }

    pub async fn get_keygen_session_max_signing_sessions(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Option<u32>, ApiError> {
        self.sessions
            .get_keygen_max_signing_sessions(self.db.readers(), keygen_session_id)
            .await
    }

    pub async fn reserve_keygen_session(
        &self,
        request: &ReserveKeygenSessionRequest,
        coordinator_enclave_id: EnclaveId,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.reserve_keygen_session_tx(request.clone(), coordinator_enclave_id)
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn reserve_keygen_session_tx(
        &self,
        request: ReserveKeygenSessionRequest,
        coordinator_enclave_id: EnclaveId,
    ) -> Result<(), ApiError> {
        self.sessions
            .reserve_keygen(conn, &request, coordinator_enclave_id, now)
            .await
    }

    pub async fn initialize_keygen_session(
        &self,
        session_id: &SessionId,
        request: &InitializeKeygenSessionRequest,
    ) -> Result<String, ApiError> {
        self.ensure_open()?;
        self.initialize_keygen_session_tx(session_id.clone(), request.clone())
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn initialize_keygen_session_tx(
        &self,
        session_id: SessionId,
        request: InitializeKeygenSessionRequest,
    ) -> Result<String, ApiError> {
        self.sessions
            .initialize_keygen(conn, &session_id, &request, now)
            .await
    }

    pub async fn get_keygen_session_by_id(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Option<KeygenSessionStatus>, ApiError> {
        self.sessions
            .get_keygen_by_id(self.db.readers(), keygen_session_id)
            .await
    }

    pub async fn get_session_public_key(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        self.sessions
            .get_session_public_key(self.db.readers(), keygen_session_id)
            .await
    }

    pub async fn register_keygen_participant_with_encrypted_data(
        &self,
        keygen_session_id: &SessionId,
        request: &RegisterKeygenParticipantRequest,
        enclave_id: EnclaveId,
        enclave_key_epoch: u64,
        session_encrypted_data: String,
        enclave_encrypted_data: String,
    ) -> Result<usize, ApiError> {
        self.ensure_open()?;
        self.register_keygen_participant_tx(
            keygen_session_id.clone(),
            request.clone(),
            enclave_id,
            enclave_key_epoch,
            session_encrypted_data,
            enclave_encrypted_data,
        )
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn register_keygen_participant_tx(
        &self,
        keygen_session_id: SessionId,
        request: RegisterKeygenParticipantRequest,
        enclave_id: EnclaveId,
        enclave_key_epoch: u64,
        session_encrypted_data: String,
        enclave_encrypted_data: String,
    ) -> Result<usize, ApiError> {
        self.sessions
            .register_keygen_participant_with_encrypted_data(
                conn,
                &keygen_session_id,
                &request,
                enclave_id,
                enclave_key_epoch,
                &session_encrypted_data,
                &enclave_encrypted_data,
                now,
            )
            .await
    }

    pub async fn get_keygen_participant(
        &self,
        keygen_session_id: &SessionId,
        user_id: &UserId,
    ) -> Result<Option<ParticipantData>, ApiError> {
        self.sessions
            .get_keygen_participant(self.db.readers(), keygen_session_id, user_id)
            .await
    }

    pub async fn get_keygen_participant_count(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        self.sessions
            .get_keygen_participant_count(self.db.readers(), keygen_session_id)
            .await
    }

    pub async fn get_participant_auth_pubkey(
        &self,
        user_id: &UserId,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<u8>, ApiError> {
        self.sessions
            .get_participant_auth_pubkey(self.db.readers(), user_id, keygen_session_id)
            .await
    }

    pub async fn update_keygen_session_status(
        &self,
        keygen_session_id: &SessionId,
        status: &KeygenSessionStatus,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.update_keygen_session_status_tx(keygen_session_id.clone(), status.clone())
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn update_keygen_session_status_tx(
        &self,
        keygen_session_id: SessionId,
        status: KeygenSessionStatus,
    ) -> Result<(), ApiError> {
        self.sessions
            .update_keygen_status(conn, &keygen_session_id, &status, now)
            .await
    }

    pub async fn create_signing_session(
        &self,
        request: &CreateSigningSessionRequest,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.create_signing_session_tx(request.clone()).await
    }

    #[sole_writer::write(conn, now)]
    async fn create_signing_session_tx(
        &self,
        request: CreateSigningSessionRequest,
    ) -> Result<(), ApiError> {
        self.sessions.create_signing(conn, &request, now).await
    }

    pub async fn get_signing_session_by_id(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Option<SigningSessionStatus>, ApiError> {
        self.sessions
            .get_signing_by_id(self.db.readers(), signing_session_id)
            .await
    }

    pub async fn get_signing_participant_count(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        self.sessions
            .get_signing_participant_count(self.db.readers(), signing_session_id)
            .await
    }

    pub async fn update_signing_session_status(
        &self,
        signing_session_id: &SessionId,
        status: &SigningSessionStatus,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.update_signing_session_status_tx(signing_session_id.clone(), status.clone())
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn update_signing_session_status_tx(
        &self,
        signing_session_id: SessionId,
        status: SigningSessionStatus,
    ) -> Result<(), ApiError> {
        self.sessions
            .update_signing_status(conn, &signing_session_id, &status, now)
            .await
    }

    pub async fn get_keygen_session_id_from_signing_session(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Option<SessionId>, ApiError> {
        self.sessions
            .get_keygen_id_from_signing(self.db.readers(), signing_session_id)
            .await
    }

    pub async fn get_processable_keygen_sessions_cursor(
        &self,
        active_states: &[KeygenStatusKind],
        batch_size: u32,
        cursor: Option<&SessionId>,
        processing_timeout_mins: u64,
        max_retries: u16,
    ) -> Result<Vec<ProcessableSessionRecord>, ApiError> {
        self.sessions
            .get_processable_keygen_cursor(
                self.db.readers(),
                active_states,
                batch_size,
                cursor,
                processing_timeout_mins,
                max_retries,
            )
            .await
    }

    pub async fn get_processable_signing_sessions_cursor(
        &self,
        active_states: &[SigningStatusKind],
        batch_size: u32,
        cursor: Option<&SessionId>,
        processing_timeout_mins: u64,
        max_retries: u16,
    ) -> Result<Vec<ProcessableSessionRecord>, ApiError> {
        self.sessions
            .get_processable_signing_cursor(
                self.db.readers(),
                active_states,
                batch_size,
                cursor,
                processing_timeout_mins,
                max_retries,
            )
            .await
    }

    pub async fn get_restorable_keygen_sessions_for_enclave(
        &self,
        enclave_id: u32,
    ) -> Result<Vec<KeygenSessionStatus>, ApiError> {
        self.sessions
            .get_restorable_keygen_for_enclave(self.db.readers(), enclave_id)
            .await
    }

    pub async fn record_keygen_restoration_failure(
        &self,
        session_id: &SessionId,
        max_attempts: i64,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.record_keygen_restoration_failure_tx(session_id.clone(), max_attempts)
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn record_keygen_restoration_failure_tx(
        &self,
        session_id: SessionId,
        max_attempts: i64,
    ) -> Result<(), ApiError> {
        self.sessions
            .record_keygen_restoration_failure(conn, &session_id, max_attempts, now)
            .await
    }

    pub async fn get_active_signing_sessions_for_enclave(
        &self,
        enclave_id: u32,
    ) -> Result<Vec<SigningSessionStatus>, ApiError> {
        self.sessions
            .get_active_signing_for_enclave(self.db.readers(), enclave_id)
            .await
    }

    pub async fn reset_signing_session_to_collecting(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.reset_signing_session_to_collecting_tx(signing_session_id.clone())
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn reset_signing_session_to_collecting_tx(
        &self,
        signing_session_id: SessionId,
    ) -> Result<(), ApiError> {
        self.sessions
            .reset_signing_to_collecting(conn, &signing_session_id, now)
            .await
    }

    pub async fn approve_signing_session(
        &self,
        signing_session_id: &SessionId,
        user_id: &UserId,
        approval: &ParticipantApproval,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.approve_signing_session_tx(
            signing_session_id.clone(),
            user_id.clone(),
            approval.clone(),
        )
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn approve_signing_session_tx(
        &self,
        signing_session_id: SessionId,
        user_id: UserId,
        approval: ParticipantApproval,
    ) -> Result<(), ApiError> {
        self.sessions
            .approve_signing(conn, &signing_session_id, &user_id, &approval, now)
            .await
    }

    pub async fn list_keygen_sessions(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<KeygenSessionStatus>, ApiError> {
        self.sessions.list_keygen(self.db.readers(), limit).await
    }

    pub async fn list_signing_sessions(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SigningSessionStatus>, ApiError> {
        self.sessions.list_signing(self.db.readers(), limit).await
    }

    // -------------------------------------------------------------------------
    // Enclave health & KMS master keys
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn update_enclave_health(
        &self,
        enclave_id: u32,
        is_healthy: bool,
        public_key: Option<String>,
        cache_duration_secs: i64,
        attestation_document: Option<String>,
        key_epoch: Option<i64>,
        key_generation_time: Option<i64>,
        startup_time: Option<i64>,
        active_sessions: Option<i32>,
    ) -> Result<(), ApiError> {
        let params = UpdateEnclaveHealthOwned {
            enclave_id,
            is_healthy,
            public_key,
            cache_duration_secs,
            attestation_document,
            key_epoch,
            key_generation_time,
            startup_time,
            active_sessions,
        };
        self.retry_while_open(|| self.update_enclave_health_tx(params.clone()))
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn update_enclave_health_tx(
        &self,
        params: UpdateEnclaveHealthOwned,
    ) -> Result<(), ApiError> {
        self.enclaves.update_health(conn, &params, now).await
    }

    pub async fn get_enclave_health(
        &self,
        enclave_id: u32,
    ) -> Result<Option<EnclaveHealthInfo>, ApiError> {
        self.enclaves
            .get_health(self.db.readers(), enclave_id)
            .await
    }

    pub async fn get_all_enclave_health(&self) -> Result<Vec<EnclaveHealthInfo>, ApiError> {
        self.enclaves.get_all_health(self.db.readers()).await
    }

    pub async fn invalidate_enclave_cache(&self, enclave_id: u32) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.invalidate_enclave_cache_tx(enclave_id).await
    }

    #[sole_writer::write(conn, now)]
    async fn invalidate_enclave_cache_tx(&self, enclave_id: u32) -> Result<(), ApiError> {
        self.enclaves.invalidate_cache(conn, enclave_id, now).await
    }

    pub async fn store_enclave_master_key(
        &self,
        enclave_id: EnclaveId,
        kms_encrypted_dek: &[u8],
        encrypted_private_key: &[u8],
        kms_key_id: &str,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.store_enclave_master_key_tx(
                enclave_id,
                kms_encrypted_dek.to_vec(),
                encrypted_private_key.to_vec(),
                kms_key_id.to_string(),
            )
        })
        .await
    }

    #[sole_writer::write(conn)]
    async fn store_enclave_master_key_tx(
        &self,
        enclave_id: EnclaveId,
        kms_encrypted_dek: Vec<u8>,
        encrypted_private_key: Vec<u8>,
        kms_key_id: String,
    ) -> Result<(), ApiError> {
        self.enclaves
            .store_master_key(
                conn,
                enclave_id,
                &kms_encrypted_dek,
                &encrypted_private_key,
                &kms_key_id,
            )
            .await
    }

    pub async fn get_enclave_master_key(
        &self,
        enclave_id: EnclaveId,
    ) -> Result<Option<EnclaveMasterKeyRecord>, ApiError> {
        self.enclaves
            .get_master_key(self.db.readers(), enclave_id)
            .await
    }

    // -------------------------------------------------------------------------
    // User keys, key slots, single-signer sessions, and pending key operations
    // -------------------------------------------------------------------------

    /// Reserve a key slot for the two-phase import flow
    pub async fn reserve_key_slot(
        &self,
        key_id: &KeyId,
        user_id: &UserId,
        enclave_id: EnclaveId,
        enclave_key_epoch: u64,
        expires_at: i64,
        auth_pubkey: &[u8],
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.reserve_key_slot_tx(ReserveKeySlotOwned {
            key_id: key_id.clone(),
            user_id: user_id.clone(),
            enclave_id,
            enclave_key_epoch,
            expires_at,
            auth_pubkey: auth_pubkey.to_vec(),
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn reserve_key_slot_tx(&self, params: ReserveKeySlotOwned) -> Result<(), ApiError> {
        self.keys.reserve_key_slot(conn, &params, now).await
    }

    /// Get a reserved key slot
    pub async fn get_reserved_key_slot(
        &self,
        key_id: &KeyId,
    ) -> Result<Option<ReservedKeySlot>, ApiError> {
        self.keys
            .get_reserved_key_slot(self.db.readers(), key_id)
            .await
    }

    /// Delete a reserved key slot (after successful import or expiry cleanup)
    pub async fn delete_reserved_key_slot(&self, key_id: &KeyId) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.delete_reserved_key_slot_tx(key_id.clone()).await
    }

    #[sole_writer::write(conn)]
    async fn delete_reserved_key_slot_tx(&self, key_id: KeyId) -> Result<(), ApiError> {
        self.keys.delete_reserved_key_slot(conn, &key_id).await
    }

    /// Store a user key
    pub async fn store_user_key(&self, params: StoreUserKeyParams<'_>) -> Result<i64, ApiError> {
        self.ensure_open()?;
        self.store_user_key_tx(params.into()).await
    }

    #[sole_writer::write(conn, now)]
    async fn store_user_key_tx(&self, params: StoreUserKeyOwned) -> Result<i64, ApiError> {
        self.keys.store_user_key(conn, &params, now).await
    }

    /// Get a user key by key_id
    pub async fn get_user_key(&self, key_id: &KeyId) -> Result<Option<UserKey>, ApiError> {
        self.keys.get_user_key(self.db.readers(), key_id).await
    }

    /// Get a user key by user_id and key_id
    pub async fn get_user_key_by_user_and_key(
        &self,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<Option<UserKey>, ApiError> {
        self.keys
            .get_user_key_by_user_and_key(self.db.readers(), user_id, key_id)
            .await
    }

    /// List all keys for a user
    pub async fn list_user_keys(&self, user_id: &UserId) -> Result<Vec<UserKey>, ApiError> {
        self.keys.list_user_keys(self.db.readers(), user_id).await
    }

    /// Delete a user key and its associated signing sessions atomically
    pub async fn delete_user_key(
        &self,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<bool, ApiError> {
        self.ensure_open()?;
        self.delete_user_key_tx(user_id.clone(), key_id.clone())
            .await
    }

    #[sole_writer::write(conn)]
    async fn delete_user_key_tx(&self, user_id: UserId, key_id: KeyId) -> Result<bool, ApiError> {
        self.keys.delete_user_key(conn, &user_id, &key_id).await
    }

    /// Get stored single-signer keys for restoration. Registration envelopes are
    /// restored through the keygen protocol, which verifies their slot proofs.
    pub async fn get_user_keys_for_enclave(
        &self,
        enclave_id: EnclaveId,
    ) -> Result<Vec<UserKey>, ApiError> {
        self.keys
            .get_user_keys_for_enclave(self.db.readers(), enclave_id)
            .await
    }

    /// Create a single signing session
    pub async fn create_single_signing_session(
        &self,
        params: CreateSingleSigningParams<'_>,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.create_single_signing_session_tx(params.into()).await
    }

    #[sole_writer::write(conn, now)]
    async fn create_single_signing_session_tx(
        &self,
        params: CreateSingleSigningOwned,
    ) -> Result<(), ApiError> {
        self.keys
            .create_single_signing_session(conn, &params, now)
            .await
    }

    /// Get a single signing session
    pub async fn get_single_signing_session(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Option<SingleSigningSession>, ApiError> {
        self.keys
            .get_single_signing_session(self.db.readers(), signing_session_id)
            .await
    }

    /// Update single signing session with result
    pub async fn update_single_signing_result(
        &self,
        signing_session_id: &SessionId,
        encrypted_signature: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.update_single_signing_result_tx(
                signing_session_id.clone(),
                encrypted_signature.map(str::to_string),
                error_message.map(str::to_string),
            )
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn update_single_signing_result_tx(
        &self,
        signing_session_id: SessionId,
        encrypted_signature: Option<String>,
        error_message: Option<String>,
    ) -> Result<(), ApiError> {
        self.keys
            .update_single_signing_result(
                conn,
                &signing_session_id,
                encrypted_signature.as_deref(),
                error_message.as_deref(),
                now,
            )
            .await
    }

    /// Get processable single signing sessions
    pub async fn get_processable_single_signing_sessions(
        &self,
        limit: i64,
    ) -> Result<Vec<SingleSigningSession>, ApiError> {
        self.keys
            .get_processable_single_signing_sessions(self.db.readers(), limit)
            .await
    }

    /// Mark single signing session as processing
    pub async fn mark_single_signing_processing(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.mark_single_signing_processing_tx(signing_session_id.clone())
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn mark_single_signing_processing_tx(
        &self,
        signing_session_id: SessionId,
    ) -> Result<(), ApiError> {
        self.keys
            .mark_single_signing_processing(conn, &signing_session_id, now)
            .await
    }

    /// Atomically move a reserved key slot to pending key import
    pub async fn move_reserved_to_pending_import(
        &self,
        key_id: &KeyId,
        encrypted_private_key: &[u8],
        auth_pubkey: &[u8],
        expires_at: i64,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.move_reserved_to_pending_import_tx(
            key_id.clone(),
            encrypted_private_key.to_vec(),
            auth_pubkey.to_vec(),
            expires_at,
        )
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn move_reserved_to_pending_import_tx(
        &self,
        key_id: KeyId,
        encrypted_private_key: Vec<u8>,
        auth_pubkey: Vec<u8>,
        expires_at: i64,
    ) -> Result<(), ApiError> {
        self.keys
            .move_reserved_to_pending_import(
                conn,
                &key_id,
                &encrypted_private_key,
                &auth_pubkey,
                expires_at,
                now,
            )
            .await
    }

    /// Create a pending key import record
    pub async fn create_pending_key_import(
        &self,
        params: CreatePendingKeyImportParams<'_>,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.create_pending_key_import_tx(params.into()).await
    }

    #[sole_writer::write(conn, now)]
    async fn create_pending_key_import_tx(
        &self,
        params: CreatePendingKeyImportOwned,
    ) -> Result<(), ApiError> {
        self.keys
            .create_pending_key_import(conn, &params, now)
            .await
    }

    /// Get a pending key import by key_id
    pub async fn get_pending_key_import(
        &self,
        key_id: &KeyId,
    ) -> Result<Option<PendingKeyImport>, ApiError> {
        self.keys
            .get_pending_key_import(self.db.readers(), key_id)
            .await
    }

    /// Get processable pending key imports (for coordinator)
    pub async fn get_processable_pending_key_imports(
        &self,
        limit: i64,
    ) -> Result<Vec<PendingKeyImport>, ApiError> {
        self.keys
            .get_processable_pending_key_imports(self.db.readers(), limit)
            .await
    }

    /// Mark pending key import as processing
    pub async fn mark_pending_key_import_processing(&self, key_id: &KeyId) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.mark_pending_key_import_processing_tx(key_id.clone())
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn mark_pending_key_import_processing_tx(&self, key_id: KeyId) -> Result<(), ApiError> {
        self.keys
            .mark_pending_key_import_processing(conn, &key_id, now)
            .await
    }

    /// Complete pending key import - atomically move to user_keys table
    pub async fn complete_pending_key_import(&self, key_id: &KeyId) -> Result<(), ApiError> {
        self.retry_while_open(|| self.complete_pending_key_import_tx(key_id.clone()))
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn complete_pending_key_import_tx(&self, key_id: KeyId) -> Result<(), ApiError> {
        self.keys
            .complete_pending_key_import(conn, &key_id, now)
            .await
    }

    /// Fail pending key import with error message
    pub async fn fail_pending_key_import(
        &self,
        key_id: &KeyId,
        error_message: &str,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.fail_pending_key_import_tx(key_id.clone(), error_message.to_string())
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn fail_pending_key_import_tx(
        &self,
        key_id: KeyId,
        error_message: String,
    ) -> Result<(), ApiError> {
        self.keys
            .fail_pending_key_import(conn, &key_id, &error_message, now)
            .await
    }

    /// Create a pending key store record
    pub async fn create_pending_key_store(
        &self,
        key_id: &KeyId,
        user_id: &UserId,
        keygen_session_id: &SessionId,
        enclave_id: EnclaveId,
        expires_at: i64,
        authorization: &str,
    ) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.create_pending_key_store_tx(CreatePendingKeyStoreOwned {
            key_id: key_id.clone(),
            user_id: user_id.clone(),
            keygen_session_id: keygen_session_id.clone(),
            enclave_id,
            expires_at,
            authorization: authorization.to_string(),
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn create_pending_key_store_tx(
        &self,
        params: CreatePendingKeyStoreOwned,
    ) -> Result<(), ApiError> {
        self.keys.create_pending_key_store(conn, &params, now).await
    }

    /// Get a pending key store by key_id
    pub async fn get_pending_key_store(
        &self,
        key_id: &KeyId,
    ) -> Result<Option<PendingKeyStore>, ApiError> {
        self.keys
            .get_pending_key_store(self.db.readers(), key_id)
            .await
    }

    /// Get processable pending key stores (for coordinator)
    pub async fn get_processable_pending_key_stores(
        &self,
        limit: i64,
    ) -> Result<Vec<PendingKeyStore>, ApiError> {
        self.keys
            .get_processable_pending_key_stores(self.db.readers(), limit)
            .await
    }

    /// Mark pending key store as processing
    pub async fn mark_pending_key_store_processing(&self, key_id: &KeyId) -> Result<(), ApiError> {
        self.ensure_open()?;
        self.mark_pending_key_store_processing_tx(key_id.clone())
            .await
    }

    #[sole_writer::write(conn, now)]
    async fn mark_pending_key_store_processing_tx(&self, key_id: KeyId) -> Result<(), ApiError> {
        self.keys
            .mark_pending_key_store_processing(conn, &key_id, now)
            .await
    }

    /// Complete pending key store - atomically store encrypted key from enclave response
    pub async fn complete_pending_key_store(
        &self,
        key_id: &KeyId,
        encrypted_private_key: &[u8],
        auth_pubkey: &[u8],
        enclave_key_epoch: u64,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.complete_pending_key_store_tx(
                key_id.clone(),
                encrypted_private_key.to_vec(),
                auth_pubkey.to_vec(),
                enclave_key_epoch,
            )
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn complete_pending_key_store_tx(
        &self,
        key_id: KeyId,
        encrypted_private_key: Vec<u8>,
        auth_pubkey: Vec<u8>,
        enclave_key_epoch: u64,
    ) -> Result<(), ApiError> {
        self.keys
            .complete_pending_key_store(
                conn,
                &key_id,
                &encrypted_private_key,
                &auth_pubkey,
                enclave_key_epoch,
                now,
            )
            .await
    }

    /// Fail pending key store with error message
    pub async fn fail_pending_key_store(
        &self,
        key_id: &KeyId,
        error_message: &str,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            self.fail_pending_key_store_tx(key_id.clone(), error_message.to_string())
        })
        .await
    }

    #[sole_writer::write(conn, now)]
    async fn fail_pending_key_store_tx(
        &self,
        key_id: KeyId,
        error_message: String,
    ) -> Result<(), ApiError> {
        self.keys
            .fail_pending_key_store(conn, &key_id, &error_message, now)
            .await
    }

    /// Get key operation status (checks both pending tables and user_keys)
    pub async fn get_key_operation_status(
        &self,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<Option<KeyOperationStatus>, ApiError> {
        self.keys
            .get_key_operation_status(self.db.readers(), user_id, key_id)
            .await
    }
}
