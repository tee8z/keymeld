mod request_auth;
#[cfg(test)]
mod writer_tests;

use crate::{
    config::DatabaseConfig,
    encrypted_data::{SigningEnclaveData, SigningSessionData},
    errors::ApiError,
    metrics::Metrics,
    session::{
        keygen::{KeygenCollectingParticipants, KeygenReserved, KeygenSessionStatus},
        signing::{SigningCollectingParticipants, SigningSessionStatus},
        types::ParticipantData,
        SessionKind,
    },
};
use anyhow::{Context, Result};
use futures::future::BoxFuture;
use keymeld_core::{
    authorization::ParticipantApproval,
    identifiers::{EnclaveId, KeyId, SessionId, UserId},
    protocol::{KeygenStatusKind, SigningStatusKind},
};
use keymeld_sdk::{
    CreateSigningSessionRequest, InitializeKeygenSessionRequest, RegisterKeygenParticipantRequest,
    ReserveKeygenSessionRequest,
};
use secp256k1::PublicKey;
use sqlx::{FromRow, SqliteConnection};
use std::{collections::BTreeMap, fmt, future::Future, sync::Arc, time::Duration};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

pub struct DbUtils;

impl DbUtils {
    pub fn current_timestamp() -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }
}

fn unix_timestamp_u64(now: OffsetDateTime) -> Result<u64, ApiError> {
    u64::try_from(now.unix_timestamp())
        .map_err(|_| ApiError::Internal("System clock precedes Unix epoch".to_string()))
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

pub struct CreatePendingKeyImportParams<'a> {
    pub key_id: &'a KeyId,
    pub user_id: &'a UserId,
    pub enclave_id: EnclaveId,
    pub enclave_key_epoch: u64,
    pub encrypted_private_key: &'a [u8],
    pub auth_pubkey: &'a [u8],
    pub expires_at: i64,
}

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
        let inner_shutdown = CancellationToken::new();
        let run = inner.run(inner_shutdown.clone());
        tokio::pin!(run);
        let result = tokio::select! {
            biased;
            result = &mut run => result,
            () = shutdown.cancelled() => {
                self.closing.cancel();
                inner_shutdown.cancel();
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
    // Request handlers can only read via `inner.readers()`; the sole writer task
    // owns the single writable connection. Clones share bounded admission.
    inner: sole_writer::Database,
    path: String,
    closing: CancellationToken,
    waiting_timeout: Duration,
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

        let (inner, writer) = sole_writer::Database::open(
            options,
            async |connection| {
                // Preserve KeyMeld's writer tuning pragmas on the sole writable connection.
                sqlx::query("PRAGMA cache_size = -64000;")
                    .execute(&mut *connection)
                    .await
                    .context("Failed to configure SQLite cache_size")?;
                sqlx::query("PRAGMA temp_store = MEMORY;")
                    .execute(&mut *connection)
                    .await
                    .context("Failed to configure SQLite temp_store")?;
                sqlx::migrate!("./migrations")
                    .run_direct(None, connection, false)
                    .await
                    .context("Failed to run database migrations")?;
                Ok(())
            },
            observer,
        )
        .await
        .context("Failed to initialize database")?;

        let closing = CancellationToken::new();
        let writer = DatabaseWriter {
            inner: Some(writer),
            closing: closing.clone(),
        };
        let db = Self {
            inner,
            path: config.path.clone(),
            closing,
            waiting_timeout: queue_wait,
        };

        info!("Database initialized successfully at: {}", config.path);

        Ok((db, writer))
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
        self.inner.stop_readiness();
    }

    pub async fn is_ready(&self) -> bool {
        !self.closing.is_cancelled() && self.inner.is_ready().await
    }

    #[cfg(test)]
    pub(crate) fn mutations_for_test(&self) -> &sole_writer::MutationSender {
        self.inner.mutations()
    }

    async fn execute<T, F>(&self, operation: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: for<'a> FnOnce(
                &'a mut SqliteConnection,
                OffsetDateTime,
            ) -> BoxFuture<'a, Result<T, ApiError>>
            + Send
            + 'static,
    {
        if self.closing.is_cancelled() {
            sole_writer::WriterObserver::on_outcome(&Metrics, sole_writer::WriteOutcome::Rejected);
            return Err(ApiError::DatabaseUnavailable);
        }
        self.inner.write(operation).await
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
                sole_writer::WriterObserver::on_outcome(
                    &Metrics,
                    sole_writer::WriteOutcome::Rejected,
                );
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
        let keygen_session_count: i64 =
            sqlx::query_scalar!("SELECT COUNT(keygen_session_id) as count FROM keygen_sessions")
                .fetch_one(self.inner.readers())
                .await?;

        let signing_session_count: i64 =
            sqlx::query_scalar!("SELECT COUNT(signing_session_id) as count FROM signing_sessions")
                .fetch_one(self.inner.readers())
                .await?;

        let active_keygen_sessions: i64 = sqlx::query_scalar!(
            "SELECT COUNT(keygen_session_id) as count FROM keygen_sessions WHERE status_name NOT IN ('completed', 'failed')"
        )
        .fetch_one(self.inner.readers())
        .await?;

        let active_signing_sessions: i64 = sqlx::query_scalar!(
            "SELECT COUNT(signing_session_id) as count FROM signing_sessions WHERE status_name NOT IN ('completed', 'failed')"
        )
        .fetch_one(self.inner.readers())
        .await?;

        let total_participants: i64 =
            sqlx::query_scalar!("SELECT COUNT(id) as count FROM keygen_participants")
                .fetch_one(self.inner.readers())
                .await?;

        let database_size = std::fs::metadata(&self.path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);

        Ok(DatabaseStats {
            total_sessions: keygen_session_count + signing_session_count,
            active_sessions: active_keygen_sessions + active_signing_sessions,
            total_keygen_sessions: keygen_session_count,
            total_signing_sessions: signing_session_count,
            active_keygen_sessions,
            active_signing_sessions,
            total_participants,
            database_size_bytes: Some(database_size),
        })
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
        let rows: Vec<String> = sqlx::query_scalar("PRAGMA quick_check;")
            .fetch_all(self.inner.readers())
            .await
            .map_err(|e| ApiError::database(format!("Database integrity check failed: {e}")))?;
        if rows.as_slice() != ["ok"] {
            let detail = rows.join("; ");
            error!("PRAGMA quick_check failed: {}", detail);
            return Err(ApiError::database(format!(
                "Database integrity check failed: {detail}"
            )));
        }

        Ok(())
    }

    pub async fn cleanup_expired_keygen_sessions(&self) -> Result<usize, ApiError> {
        self.execute(|connection, now| {
            Box::pin(async move {
                let current_time = now.unix_timestamp();

                let deleted_sessions = sqlx::query!(
                    "DELETE FROM keygen_sessions WHERE expires_at < $1",
                    current_time
                )
                .execute(&mut *connection)
                .await?
                .rows_affected();

                if deleted_sessions > 0 {
                    debug!("Cleaned up {} expired keygen sessions", deleted_sessions);
                }

                Ok(deleted_sessions as usize)
            })
        })
        .await
    }

    pub async fn cleanup_old_completed_keygen_sessions(
        &self,
        retention_hours: u64,
    ) -> Result<usize, ApiError> {
        self.execute(move |connection, now| {
            Box::pin(async move {
                let current_time = now.unix_timestamp();
                let cutoff_time = current_time - (retention_hours as i64 * 3600);

                let deleted_sessions = sqlx::query!(
                    r#"DELETE FROM keygen_sessions
                     WHERE status_name IN ('completed', 'failed')
                     AND (completed_at < $1 OR failed_at < $2)"#,
                    cutoff_time,
                    cutoff_time
                )
                .execute(&mut *connection)
                .await?
                .rows_affected();

                if deleted_sessions > 0 {
                    debug!(
                        "Cleaned up {} old completed/failed keygen sessions",
                        deleted_sessions
                    );
                }

                Ok(deleted_sessions as usize)
            })
        })
        .await
    }

    pub async fn cleanup_expired_signing_sessions(&self) -> Result<usize, ApiError> {
        self.execute(|connection, now| {
            Box::pin(async move {
                let current_time = now.unix_timestamp();

                let deleted_sessions = sqlx::query!(
                    "DELETE FROM signing_sessions WHERE expires_at < $1",
                    current_time
                )
                .execute(&mut *connection)
                .await?
                .rows_affected();

                if deleted_sessions > 0 {
                    debug!("Cleaned up {} expired signing sessions", deleted_sessions);
                }

                Ok(deleted_sessions as usize)
            })
        })
        .await
    }

    pub async fn cleanup_old_completed_signing_sessions(
        &self,
        retention_hours: u64,
    ) -> Result<usize, ApiError> {
        self.execute(move |connection, now| {
            Box::pin(async move {
                let current_time = now.unix_timestamp();
                let cutoff_time = current_time - (retention_hours as i64 * 3600);

                let deleted_sessions = sqlx::query!(
                    r#"DELETE FROM signing_sessions
                     WHERE status_name IN ('completed', 'failed')
                     AND (completed_at < $1 OR failed_at < $2)"#,
                    cutoff_time,
                    cutoff_time
                )
                .execute(&mut *connection)
                .await?
                .rows_affected();

                if deleted_sessions > 0 {
                    debug!(
                        "Cleaned up {} old completed/failed signing sessions",
                        deleted_sessions
                    );
                }

                Ok(deleted_sessions as usize)
            })
        })
        .await
    }

    pub async fn count_signing_sessions_for_keygen(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) as count FROM signing_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_one(self.inner.readers())
        .await?;

        Ok(count as usize)
    }

    pub async fn get_keygen_session_max_signing_sessions(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Option<u32>, ApiError> {
        let row = sqlx::query!(
            "SELECT max_signing_sessions FROM keygen_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row.and_then(|r| r.max_signing_sessions.map(|s| s as u32)))
    }

    pub async fn reserve_keygen_session(
        &self,
        request: &ReserveKeygenSessionRequest,
        coordinator_enclave_id: EnclaveId,
    ) -> Result<(), ApiError> {
        let request = request.clone();
        self.execute(move |connection, now| Box::pin(async move {
                let current_time = now.unix_timestamp();
                let expires_at = current_time + request.timeout_secs as i64;

                let status = KeygenSessionStatus::Reserved(KeygenReserved {
                    authorization_manifest: Box::new(request.authorization_manifest.clone()),
                    keygen_session_id: request.keygen_session_id.clone(),
                    coordinator_user_id: request.coordinator_user_id.clone(),
                    coordinator_enclave_id,
                    expected_participants: request.expected_participants.clone(),
                    created_at: current_time as u64,
                    expires_at: expires_at as u64,
                    max_signing_sessions: request.max_signing_sessions,
                    encrypted_taproot_tweak: request.encrypted_taproot_tweak.clone(),
                    subset_definitions: request
                        .subset_definitions
                        .iter()
                        .map(|s| keymeld_core::protocol::SubsetDefinition {
                            subset_id: s.subset_id,
                            participants: s.participants.clone(),
                        })
                        .collect(),
                });

                let status_json = serde_json::to_string(&status).map_err(|e| {
                    ApiError::Serialization(format!("Failed to serialize keygen status: {e}"))
                })?;

                let status_name = status.kind().to_string();
                let keygen_session_id = &request.keygen_session_id;
                let coordinator_enclave_id: i64 = coordinator_enclave_id.into();
                let max_signing_sessions = request.max_signing_sessions.map(|max| max as i64);
                let expected_participants_json =
                    serde_json::to_string(&request.expected_participants)?;

                sqlx::query!(
                    r#"INSERT INTO keygen_sessions (
                        keygen_session_id, status_name, coordinator_enclave_id, created_at,
                        expires_at, updated_at, retry_count, max_signing_sessions,
                        expected_participants, status, session_encrypted_data, enclave_encrypted_data,
                        session_public_key
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL, NULL, NULL)"#,
                    keygen_session_id,
                    status_name,
                    coordinator_enclave_id,
                    current_time,
                    expires_at,
                    current_time,
                    0i32,
                    max_signing_sessions,
                    expected_participants_json,
                    status_json
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            }))
            .await
    }

    pub async fn initialize_keygen_session(
        &self,
        session_id: &SessionId,
        request: &InitializeKeygenSessionRequest,
    ) -> Result<String, ApiError> {
        let session_id = session_id.clone();
        let request = request.clone();

        self.execute(move |connection, now| Box::pin(async move {
                // First get the existing reserved session
                let existing_row = sqlx::query!(
                    "SELECT status, coordinator_enclave_id FROM keygen_sessions WHERE keygen_session_id = $1",
                    session_id
                )
                .fetch_optional(&mut *connection)
                .await?;

                let existing_row = existing_row.ok_or_else(|| {
                    ApiError::NotFound("Keygen session not found".to_string())
                })?;

                let status_json: String = existing_row.status;
                let existing_status: KeygenSessionStatus = serde_json::from_str(&status_json)
                    .map_err(|e| ApiError::Internal(format!("Failed to deserialize session status: {e}")))?;

                // Validate that session is in Reserved state
                let reserved_session = match existing_status {
                    KeygenSessionStatus::Reserved(reserved) => reserved,
                    _ => return Err(ApiError::BadRequest("Session is not in reserved state".to_string())),
                };

                let current_time = now.unix_timestamp();
                if reserved_session.expires_at <= unix_timestamp_u64(now)? {
                    return Err(ApiError::conflict("Keygen reservation has expired"));
                }
                request.verify_authorization(
                    &session_id,
                    &reserved_session.authorization_manifest.manifest.creator_pubkey,
                ).map_err(|e| ApiError::unauthorized(format!("Invalid initialization authorization: {e}")))?;
                if request.session_public_key != reserved_session.authorization_manifest.manifest.session_public_key {
                    return Err(ApiError::bad_request("Session public key does not match reservation"));
                }
                request.recipient_authorization.verify(&reserved_session.authorization_manifest)
                    .map_err(|e| ApiError::unauthorized(format!("Invalid enclave recipients: {e}")))?;

                let coordinator_pubkey = match PublicKey::from_slice(&request.coordinator_pubkey) {
                    Ok(pubkey) => pubkey,
                    Err(e) => {
                        return Err(ApiError::bad_request(format!(
                            "Invalid coordinator public key: {e}"
                        )))
                    }
                };

                // Create the new CollectingParticipants status
                let new_status = KeygenSessionStatus::CollectingParticipants(KeygenCollectingParticipants {
                    recipient_authorization: Box::new(request.recipient_authorization.clone()),
                    authorization_manifest: reserved_session.authorization_manifest,
                    keygen_session_id: reserved_session.keygen_session_id,
                    coordinator_pubkey,
                    coordinator_encrypted_private_key: String::new(),
                    session_public_key: request.session_public_key.clone(),
                    encrypted_session_secret: request.encrypted_session_secret.clone(),
                    coordinator_enclave_id: reserved_session.coordinator_enclave_id,
                    expected_participants: reserved_session.expected_participants,
                    registered_participants: BTreeMap::new(),
                    created_at: reserved_session.created_at,
                    expires_at: reserved_session.expires_at,
                    required_enclave_epochs: BTreeMap::new(),
                    encrypted_taproot_tweak: reserved_session.encrypted_taproot_tweak,
                    subset_definitions: reserved_session.subset_definitions,
                });

                let status_json = serde_json::to_string(&new_status).map_err(|e| {
                    ApiError::Serialization(format!("Failed to serialize keygen status: {e}"))
                })?;

                let status_name = new_status.kind().to_string();
                let session_encrypted_data = request.encrypted_session_data.clone();
                let enclave_encrypted_data: Option<String> = None;
                let session_public_key = request.session_public_key.as_slice();

                // Update the session with encrypted data and new status
                sqlx::query!(
                    r#"UPDATE keygen_sessions SET
                        status_name = $1,
                        status = $2,
                        session_encrypted_data = $3,
                        enclave_encrypted_data = $4,
                        session_public_key = $5,
                        updated_at = $6
                    WHERE keygen_session_id = $7"#,
                    status_name,
                    status_json,
                    session_encrypted_data,
                    enclave_encrypted_data,
                    session_public_key,
                    current_time,
                    session_id
                )
                .execute(&mut *connection)
                .await?;

                Ok(request.encrypted_session_secret.clone())
            }))
            .await
    }

    pub async fn get_keygen_session_by_id(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Option<KeygenSessionStatus>, ApiError> {
        let row = sqlx::query!(
            "SELECT status FROM keygen_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_optional(self.inner.readers())
        .await?;

        match row {
            Some(row) => {
                let status_json: String = row.status;
                let mut status: KeygenSessionStatus =
                    serde_json::from_str(&status_json).map_err(|e| {
                        ApiError::Serialization(format!("Failed to deserialize keygen status: {e}"))
                    })?;

                // Load and merge participants from the keygen_participants table
                let participants = self.get_keygen_participants(keygen_session_id).await?;

                let participants_map: BTreeMap<UserId, ParticipantData> = participants
                    .into_iter()
                    .map(|p| (p.user_id.clone(), p))
                    .collect();
                if let Err(e) = status.merge_participants(participants_map) {
                    warn!("Failed to merge participants: {}", e);
                }

                Ok(Some(status))
            }
            None => Ok(None),
        }
    }

    pub async fn get_session_public_key(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let row = sqlx::query!(
            "SELECT session_public_key FROM keygen_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_optional(self.inner.readers())
        .await?;

        match row {
            Some(row) => Ok(row.session_public_key),
            None => Ok(None),
        }
    }

    /// Claim one authorized slot and persist its key in the same transaction.
    pub async fn register_keygen_participant_with_encrypted_data(
        &self,
        keygen_session_id: &SessionId,
        request: &RegisterKeygenParticipantRequest,
        enclave_id: EnclaveId,
        enclave_key_epoch: u64,
        session_encrypted_data: String,
        enclave_encrypted_data: String,
    ) -> Result<usize, ApiError> {
        let keygen_session_id = keygen_session_id.clone();
        let request = request.clone();
        self.execute(move |connection, now| Box::pin(async move {
                let status_json: String = sqlx::query_scalar(
                    "SELECT status FROM keygen_sessions WHERE keygen_session_id = ?",
                )
                .bind(&keygen_session_id)
                .fetch_optional(&mut *connection)
                .await?
                .ok_or_else(|| ApiError::not_found("Keygen session not found"))?;
                let status: KeygenSessionStatus = serde_json::from_str(&status_json)?;
                let collecting = match status {
                    KeygenSessionStatus::CollectingParticipants(s) => s,
                    _ => return Err(ApiError::conflict("Keygen session is not collecting participants")),
                };
                let current_time = now.unix_timestamp();
                if collecting.expires_at <= unix_timestamp_u64(now)? {
                    return Err(ApiError::conflict("Keygen session has expired"));
                }
                if request.keygen_session_id != keygen_session_id
                    || !collecting.expected_participants.contains(&request.user_id)
                {
                    return Err(ApiError::bad_request("Participant is not expected in this session"));
                }
                request.registration_authorization
                    .verify(&collecting.authorization_manifest, &enclave_encrypted_data)
                    .map_err(|e| ApiError::unauthorized(format!("Invalid slot authorization: {e}")))?;
                let context = &request.registration_authorization.context;
                let (scope_session_id, _) = collecting
                    .authorization_manifest
                    .registration_scope()
                    .map_err(|e| ApiError::bad_request(format!("Invalid session manifest: {e}")))?;
                if context.user_id != request.user_id
                    || context.keygen_session_id != scope_session_id
                    || context.enclave_id != enclave_id
                    || context.enclave_key_epoch != enclave_key_epoch
                    || context.public_key != request.public_key
                    || context.auth_pubkey != request.auth_pubkey
                    || context.require_signing_approval != request.require_signing_approval
                {
                    return Err(ApiError::bad_request("Registration does not match its authorized context"));
                }
                let registration_authorization = serde_json::to_string(&request.registration_authorization)?;
                let existing: Option<(String, Vec<u8>, Option<String>)> = sqlx::query_as(
                    "SELECT kp.registration_authorization, uk.encrypted_private_key, kp.session_encrypted_data \
                     FROM keygen_participants kp JOIN user_keys uk ON uk.id = kp.user_key_id \
                     WHERE kp.keygen_session_id = ? AND kp.user_id = ?",
                )
                .bind(&keygen_session_id)
                .bind(&request.user_id)
                .fetch_optional(&mut *connection)
                .await?;
                let encrypted_private_key = hex::decode(&enclave_encrypted_data)
                    .map_err(|e| ApiError::bad_request(format!("Invalid encrypted key: {e}")))?;
                if let Some((authorization, ciphertext, session_data)) = existing {
                    if authorization != registration_authorization
                        || ciphertext != encrypted_private_key
                        || session_data.as_deref() != Some(&session_encrypted_data)
                    {
                        return Err(ApiError::conflict("Participant slot is already claimed"));
                    }
                } else {
                    let key_id = KeyId::new_v7();
                    let user_key_id: i64 = sqlx::query_scalar(
                        "INSERT INTO user_keys (user_id, key_id, enclave_id, enclave_key_epoch, \
                         encrypted_private_key, auth_pubkey, origin_keygen_session_id, created_at, updated_at) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                    )
                    .bind(&request.user_id)
                    .bind(&key_id)
                    .bind(i64::from(enclave_id))
                    .bind(enclave_key_epoch as i64)
                    .bind(&encrypted_private_key)
                    .bind(&request.auth_pubkey)
                    .bind(&keygen_session_id)
                    .bind(current_time)
                    .bind(current_time)
                    .fetch_one(&mut *connection)
                    .await?;
                    let inserted = sqlx::query(
                        "INSERT INTO keygen_participants (keygen_session_id, user_id, user_key_id, \
                         registered_at, require_signing_approval, session_encrypted_data, registration_authorization) \
                         VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(keygen_session_id, user_id) DO NOTHING",
                    )
                    .bind(&keygen_session_id)
                    .bind(&request.user_id)
                    .bind(user_key_id)
                    .bind(current_time)
                    .bind(request.require_signing_approval)
                    .bind(&session_encrypted_data)
                    .bind(&registration_authorization)
                    .execute(&mut *connection)
                    .await?;
                    if inserted.rows_affected() != 1 {
                        return Err(ApiError::conflict("Participant slot is already claimed"));
                    }
                }
                let count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM keygen_participants WHERE keygen_session_id = ?",
                )
                .bind(&keygen_session_id)
                .fetch_one(&mut *connection)
                .await?;
                Ok(count as usize)
            }))
            .await
    }

    async fn get_keygen_participants(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<ParticipantData>, ApiError> {
        // Join with user_keys to get enclave info and auth_pubkey
        // Use hex() to convert encrypted_private_key BLOB to hex string directly
        let participants = sqlx::query_as!(
            ParticipantData,
            r#"SELECT
                kp.user_id as "user_id!: UserId",
                kp.user_key_id as "user_key_id!",
                uk.enclave_id as "enclave_id!: EnclaveId",
                uk.enclave_key_epoch as "enclave_key_epoch!: u64",
                kp.require_signing_approval as "require_signing_approval!: bool",
                uk.auth_pubkey as "auth_pubkey!",
                kp.session_encrypted_data,
                kp.registration_authorization as "registration_authorization!",
                hex(uk.encrypted_private_key) as "enclave_encrypted_data!: String"
             FROM keygen_participants kp
             JOIN user_keys uk ON kp.user_key_id = uk.id
             WHERE kp.keygen_session_id = $1
             ORDER BY kp.registered_at ASC"#,
            keygen_session_id
        )
        .fetch_all(self.inner.readers())
        .await?;

        Ok(participants)
    }

    /// Get a single keygen participant by session ID and user ID.
    pub async fn get_keygen_participant(
        &self,
        keygen_session_id: &SessionId,
        user_id: &UserId,
    ) -> Result<Option<ParticipantData>, ApiError> {
        let participant = sqlx::query_as!(
            ParticipantData,
            r#"SELECT
                kp.user_id as "user_id!: UserId",
                kp.user_key_id as "user_key_id!",
                uk.enclave_id as "enclave_id!: EnclaveId",
                uk.enclave_key_epoch as "enclave_key_epoch!: u64",
                kp.require_signing_approval as "require_signing_approval!: bool",
                uk.auth_pubkey as "auth_pubkey!",
                kp.session_encrypted_data,
                kp.registration_authorization as "registration_authorization!",
                hex(uk.encrypted_private_key) as "enclave_encrypted_data!: String"
             FROM keygen_participants kp
             JOIN user_keys uk ON kp.user_key_id = uk.id
             WHERE kp.keygen_session_id = $1 AND kp.user_id = $2"#,
            keygen_session_id,
            user_id
        )
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(participant)
    }

    pub async fn get_keygen_participant_count(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) as count FROM keygen_participants WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_one(self.inner.readers())
        .await?;

        Ok(count as usize)
    }

    pub async fn get_participant_auth_pubkey(
        &self,
        user_id: &UserId,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<u8>, ApiError> {
        // Join with user_keys to get the auth_pubkey
        let auth_pubkey: Vec<u8> = sqlx::query_scalar!(
            r#"SELECT uk.auth_pubkey
             FROM keygen_participants kp
             JOIN user_keys uk ON kp.user_key_id = uk.id
             WHERE kp.user_id = $1 AND kp.keygen_session_id = $2"#,
            user_id,
            keygen_session_id
        )
        .fetch_one(self.inner.readers())
        .await?;

        Ok(auth_pubkey)
    }

    pub async fn update_keygen_session_status(
        &self,
        keygen_session_id: &SessionId,
        status: &KeygenSessionStatus,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            let keygen_session_id = keygen_session_id.clone();
            let status = status.clone();
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let status_json = serde_json::to_string(&status).map_err(|e| {
                        ApiError::Serialization(format!("Failed to serialize keygen status: {e}"))
                    })?;

                    let status_name = status.kind().to_string();
                    let current_time = now.unix_timestamp();

                    sqlx::query!(
                        r#"UPDATE keygen_sessions
                     SET status = $1, status_name = $2, updated_at = $3,
                         completed_at = CASE WHEN $4 = 'completed' THEN $5 ELSE completed_at END,
                         failed_at = CASE WHEN $6 = 'failed' THEN $7 ELSE failed_at END
                     WHERE keygen_session_id = $8"#,
                        status_json,
                        status_name,
                        current_time,
                        status_name,
                        current_time,
                        status_name,
                        current_time,
                        keygen_session_id
                    )
                    .execute(&mut *connection)
                    .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    pub async fn create_signing_session(
        &self,
        request: &CreateSigningSessionRequest,
    ) -> Result<(), ApiError> {
        let request = request.clone();
        self.execute(move |connection, now| Box::pin(async move {
                // First get the keygen session status
                let keygen_session_id = &request.keygen_session_id;
                let keygen_row = sqlx::query!(
                    "SELECT status FROM keygen_sessions WHERE keygen_session_id = $1",
                    keygen_session_id
                )
                .fetch_optional(&mut *connection)
                .await?
                .ok_or(ApiError::not_found("Keygen session not found"))?;

                let status_json: String = keygen_row.status;
                let keygen_status: KeygenSessionStatus =
                    serde_json::from_str(&status_json).map_err(|e| {
                        ApiError::Serialization(format!("Failed to deserialize keygen status: {e}"))
                    })?;

                let manifest = keygen_status.authorization_manifest()
                    .ok_or_else(|| ApiError::conflict("Session does not support signing authorization"))?;
                if request.signing_authorization.timeout_secs != request.timeout_secs {
                    return Err(ApiError::bad_request("Signing timeout differs from authorization"));
                }
                request.signing_authorization.verify(
                    &manifest.manifest.signing_pubkey,
                    &request.keygen_session_id,
                    &request.signing_session_id,
                    &request.enclave_batch_items(),
                ).map_err(|e| ApiError::unauthorized(format!("Invalid signing authorization: {e}")))?;

                let (encrypted_session_secret, coordinator_encrypted_private_key, taproot_tweak) =
                    match &keygen_status {
                        KeygenSessionStatus::Completed(completed) => (
                            completed.encrypted_session_secret.clone(),
                            completed.coordinator_encrypted_private_key.clone(),
                            completed.encrypted_taproot_tweak.clone(),
                        ),
                        _ => {
                            return Err(ApiError::bad_request(
                                "Keygen session must be completed before signing",
                            ))
                        }
                    };

                let keygen_participants: Vec<ParticipantData> = sqlx::query_as!(
                    ParticipantData,
                    r#"SELECT
                        kp.user_id as "user_id!: UserId",
                        kp.user_key_id as "user_key_id!",
                        uk.enclave_id as "enclave_id!: EnclaveId",
                        uk.enclave_key_epoch as "enclave_key_epoch!: u64",
                        kp.require_signing_approval as "require_signing_approval!: bool",
                        uk.auth_pubkey as "auth_pubkey!",
                        kp.session_encrypted_data,
                kp.registration_authorization as "registration_authorization!",
                        hex(uk.encrypted_private_key) as "enclave_encrypted_data!: String"
                     FROM keygen_participants kp
                     JOIN user_keys uk ON kp.user_key_id = uk.id
                     WHERE kp.keygen_session_id = $1
                     ORDER BY kp.registered_at ASC"#,
                    keygen_session_id
                )
                .fetch_all(&mut *connection)
                .await?;

                let expected_participants: Vec<UserId> = keygen_participants
                    .iter()
                    .map(|p| p.user_id.clone())
                    .collect();

                let current_time = now.unix_timestamp();
                let expires_at = current_time + request.timeout_secs as i64;

                let participants_requiring_approval: Vec<UserId> = keygen_participants
                    .iter()
                    .filter(|p| p.require_signing_approval)
                    .map(|p| p.user_id.clone())
                    .collect();

                // Convert keygen participants to registered participants map (clone to reuse later)
                let registered_participants: BTreeMap<UserId, ParticipantData> = keygen_participants
                    .iter()
                    .map(|p| (p.user_id.clone(), p.clone()))
                    .collect();

                // Create initial signing session status - CollectingParticipants
                let status = SigningSessionStatus::CollectingParticipants(SigningCollectingParticipants {
                    signing_authorization: request.signing_authorization.clone(),
                    approval_signatures: Vec::new(),
                    signing_session_id: request.signing_session_id.clone(),
                    keygen_session_id: request.keygen_session_id.clone(),
                    batch_items: request.batch_items.clone(),
                    expected_participants: expected_participants.clone(),
                    registered_participants,
                    coordinator_encrypted_private_key: Some(coordinator_encrypted_private_key.clone()),
                    encrypted_session_secret: Some(encrypted_session_secret.clone()),
                    created_at: current_time as u64,
                    expires_at: expires_at as u64,
                    required_enclave_epochs: BTreeMap::new(),
                    encrypted_taproot_tweak: taproot_tweak.clone(),
                    participants_requiring_approval,
                    approved_participants: Vec::new(),
                });

                let status_json = serde_json::to_string(&status).map_err(|e| {
                    ApiError::Serialization(format!("Failed to serialize signing status: {e}"))
                })?;
                let status_name = status.kind().to_string();
                let correlation_id_bytes: Option<Vec<u8>> = None;

                // Create initial empty signing session data (will be populated after enclave initialization)
                // Use first batch item's message_hash for database storage
                let first_message_hash = request
                    .batch_items
                    .first()
                    .map(|item| item.message_hash.clone())
                    .unwrap_or_default();

                let session_data = SigningSessionData {
                    message: Vec::new(), // Will be populated after decryption in enclave
                    message_hash: first_message_hash.clone(),
                    signed_message: None,
                    adaptor_configs: Vec::new(), // Will be populated after decryption in enclave
                    adaptor_signatures: None,
                };
                let session_encrypted = serde_json::to_string(&session_data).map_err(|e| {
                    ApiError::Serialization(format!("Failed to serialize session data: {e}"))
                })?;

                // Create enclave data with coordinator private key and session secret
                let enclave_data = SigningEnclaveData {
                    coordinator_private_key: coordinator_encrypted_private_key.clone(),
                    session_secret: encrypted_session_secret.clone(),
                };
                let enclave_encrypted = serde_json::to_string(&enclave_data).map_err(|e| {
                    ApiError::Serialization(format!("Failed to serialize enclave data: {e}"))
                })?;

                let signing_session_id = &request.signing_session_id;
                let message_hash = first_message_hash.as_slice();
                let expected_participants_json = serde_json::to_string(&expected_participants)?;

                sqlx::query!(
                    r#"INSERT INTO signing_sessions (
                        signing_session_id, keygen_session_id, status_name, created_at,
                        expires_at, updated_at, retry_count, correlation_id, message_hash,
                        expected_participants, status, session_encrypted_data, enclave_encrypted_data
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"#,
                    signing_session_id,
                    keygen_session_id,
                    status_name,
                    current_time,
                    expires_at,
                    current_time,
                    0i32,
                    correlation_id_bytes,
                    message_hash,
                    expected_participants_json,
                    status_json,
                    session_encrypted,
                    enclave_encrypted
                )
                .execute(&mut *connection)
                .await?;

                for participant in &keygen_participants {
                    let participant_session_encrypted = &participant.session_encrypted_data;
                    let user_id = &participant.user_id;
                    let user_key_id = participant.user_key_id;

                    sqlx::query!(
                        r#"INSERT INTO signing_participants (
                            signing_session_id, user_id, user_key_id,
                            registered_at, session_encrypted_data
                        ) VALUES ($1, $2, $3, $4, $5)"#,
                        signing_session_id,
                        user_id,
                        user_key_id,
                        current_time,
                        participant_session_encrypted
                    )
                    .execute(&mut *connection)
                    .await?;
                }

                Ok(())
            }))
            .await
    }

    pub async fn get_signing_session_by_id(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Option<SigningSessionStatus>, ApiError> {
        tracing::debug!("Loading signing session {}", signing_session_id);

        let row = sqlx::query!(
            "SELECT status FROM signing_sessions WHERE signing_session_id = $1",
            signing_session_id
        )
        .fetch_optional(self.inner.readers())
        .await
        .map_err(|e| {
            tracing::error!(
                "Failed to fetch signing session {} from database: {}",
                signing_session_id,
                e
            );
            ApiError::database(format!("Failed to fetch signing session: {e}"))
        })?;

        match row {
            Some(row) => {
                let status_json: String = row.status;
                tracing::debug!(
                    "Deserializing signing session {} status JSON",
                    signing_session_id
                );

                let mut status: SigningSessionStatus =
                    serde_json::from_str(&status_json).map_err(|e| {
                        tracing::error!(
                            "Failed to deserialize signing session {} status: {}",
                            signing_session_id,
                            e
                        );
                        ApiError::Serialization(format!(
                            "Failed to deserialize signing status for session {}: {e}",
                            signing_session_id
                        ))
                    })?;

                // Status loaded successfully - participants should already be populated during creation

                if let SigningSessionStatus::CollectingParticipants(ref mut collecting) = status {
                    tracing::debug!(
                        "Loading approval data for signing session {} (keygen: {})",
                        signing_session_id,
                        collecting.keygen_session_id
                    );

                    let participants_requiring_approval = self
                        .get_participants_requiring_approval(&collecting.keygen_session_id)
                        .await
                        .map_err(|e| {
                            tracing::error!("Failed to get participants requiring approval for signing session {}: {}",
                                signing_session_id, e);
                            e
                        })?;

                    let proofs = self
                        .get_signing_session_approvals(signing_session_id)
                        .await
                        .map_err(|e| {
                            tracing::error!(
                                "Failed to get approved participants for signing session {}: {}",
                                signing_session_id,
                                e
                            );
                            e
                        })?;

                    let batch =
                        crate::session::signing::enclave_batch_items(&collecting.batch_items);
                    let now = DbUtils::current_timestamp() as u64;
                    collecting.approval_signatures = proofs
                        .into_iter()
                        .filter(|proof| {
                            collecting
                                .registered_participants
                                .get(&proof.user_id)
                                .is_some_and(|participant| {
                                    proof
                                        .verify(
                                            &participant.auth_pubkey,
                                            &collecting.keygen_session_id,
                                            signing_session_id,
                                            &batch,
                                            now,
                                        )
                                        .is_ok()
                                })
                        })
                        .collect();
                    let approved_participants: Vec<UserId> = collecting
                        .approval_signatures
                        .iter()
                        .map(|proof| proof.user_id.clone())
                        .collect();

                    tracing::debug!(
                        "Signing session {} loaded: {} requiring approval, {} approved",
                        signing_session_id,
                        participants_requiring_approval.len(),
                        approved_participants.len()
                    );

                    collecting.participants_requiring_approval = participants_requiring_approval;
                    collecting.approved_participants = approved_participants;
                }

                tracing::debug!("Loaded signing session {}", signing_session_id);
                Ok(Some(status))
            }
            None => {
                tracing::debug!(
                    "Signing session {} not found in database",
                    signing_session_id
                );
                Ok(None)
            }
        }
    }

    pub async fn get_signing_participant_count(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) as count FROM signing_participants WHERE signing_session_id = $1",
            signing_session_id
        )
        .fetch_one(self.inner.readers())
        .await?;

        Ok(count as usize)
    }

    pub async fn update_signing_session_status(
        &self,
        signing_session_id: &SessionId,
        status: &SigningSessionStatus,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            let signing_session_id = signing_session_id.clone();
            let status = status.clone();
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let status_json = serde_json::to_string(&status).map_err(|e| {
                        ApiError::Serialization(format!("Failed to serialize signing status: {e}"))
                    })?;

                    let status_name = status.kind().to_string();
                    let current_time = now.unix_timestamp();

                    sqlx::query!(
                        r#"UPDATE signing_sessions
                     SET status = $1, status_name = $2, updated_at = $3,
                         completed_at = CASE WHEN $4 = 'completed' THEN $5 ELSE completed_at END,
                         failed_at = CASE WHEN $6 = 'failed' THEN $7 ELSE failed_at END
                     WHERE signing_session_id = $8"#,
                        status_json,
                        status_name,
                        current_time,
                        status_name,
                        current_time,
                        status_name,
                        current_time,
                        signing_session_id
                    )
                    .execute(&mut *connection)
                    .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    pub async fn get_keygen_session_id_from_signing_session(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Option<SessionId>, ApiError> {
        let row: Option<SessionId> = sqlx::query_scalar!(
            r#"SELECT keygen_session_id as "keygen_session_id: SessionId" FROM signing_sessions WHERE signing_session_id = $1"#,
            signing_session_id
        )
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// Note: This function uses dynamic SQL building instead of `sqlx::query!` macros because
    /// SQLite does not support binding arrays to `IN` clauses. The sqlx macros require all
    /// query parameters to be known at compile time, but the number of `active_states` varies
    /// at runtime. PostgreSQL supports `= ANY($1)` with array binding as an alternative, but
    /// SQLite has no equivalent. If sqlx adds support for array parameter expansion in macros
    /// for SQLite in the future, this could be converted to use compile-time checked queries.
    /// See: https://github.com/launchbadge/sqlx/blob/main/FAQ.md
    pub async fn get_processable_keygen_sessions_cursor(
        &self,
        active_states: &[KeygenStatusKind],
        batch_size: u32,
        cursor: Option<&SessionId>,
        processing_timeout_mins: u64,
        max_retries: u16,
    ) -> Result<Vec<ProcessableSessionRecord>, ApiError> {
        let current_time = DbUtils::current_timestamp();
        let timeout_seconds = processing_timeout_mins * 60;

        let placeholders = active_states
            .iter()
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(",");

        let cursor_condition = if cursor.is_some() {
            "AND keygen_session_id > ?"
        } else {
            ""
        };

        let query = format!(
            r#"
            SELECT keygen_session_id as session_id, 'keygen' as session_kind
            FROM keygen_sessions
            WHERE status_name IN ({placeholders})
              AND expires_at > ?
              AND (
                  processing_started_at IS NULL
                  OR processing_started_at < ? - ?
                  OR last_processing_attempt IS NULL
                  OR last_processing_attempt < ? - ?
              )
              AND retry_count < ?
              {cursor_condition}
            ORDER BY keygen_session_id ASC
            LIMIT ?
            "#
        );

        let mut query_builder =
            sqlx::query_as::<_, ProcessableSessionRecord>(sqlx::AssertSqlSafe(query));

        for status in active_states {
            query_builder = query_builder.bind(status.as_ref());
        }

        query_builder = query_builder
            .bind(current_time) // expires_at > ?
            .bind(current_time) // processing_started_at < ? - ?
            .bind(timeout_seconds as i64)
            .bind(current_time) // last_processing_attempt < ? - ?
            .bind(timeout_seconds as i64)
            .bind(max_retries);

        if let Some(cursor) = cursor {
            query_builder = query_builder.bind(cursor);
        }

        query_builder = query_builder.bind(batch_size as i32);

        let records = query_builder
            .fetch_all(self.inner.readers())
            .await
            .map_err(|e| {
                ApiError::database(format!(
                    "Failed to fetch processable keygen sessions with cursor: {e}"
                ))
            })?;

        Ok(records)
    }

    pub async fn get_processable_signing_sessions_cursor(
        &self,
        active_states: &[SigningStatusKind],
        batch_size: u32,
        cursor: Option<&SessionId>,
        processing_timeout_mins: u64,
        max_retries: u16,
    ) -> Result<Vec<ProcessableSessionRecord>, ApiError> {
        let current_time = DbUtils::current_timestamp();
        let timeout_seconds = processing_timeout_mins * 60;

        let placeholders = active_states
            .iter()
            .map(|_| "?")
            .collect::<Vec<_>>()
            .join(",");

        let cursor_condition = if cursor.is_some() {
            "AND signing_session_id > ?"
        } else {
            ""
        };

        let query = format!(
            r#"
            SELECT signing_session_id as session_id, 'signing' as session_kind
            FROM signing_sessions
            WHERE status_name IN ({placeholders})
              AND expires_at > ?
              AND (
                  processing_started_at IS NULL
                  OR processing_started_at < ? - ?
                  OR last_processing_attempt IS NULL
                  OR last_processing_attempt < ? - ?
              )
              AND retry_count < ?
              {cursor_condition}
            ORDER BY signing_session_id ASC
            LIMIT ?
            "#
        );

        let mut query_builder =
            sqlx::query_as::<_, ProcessableSessionRecord>(sqlx::AssertSqlSafe(query));

        for status in active_states {
            query_builder = query_builder.bind(status.as_ref());
        }

        query_builder = query_builder
            .bind(current_time) // expires_at > ?
            .bind(current_time) // processing_started_at < ? - ?
            .bind(timeout_seconds as i64)
            .bind(current_time) // last_processing_attempt < ? - ?
            .bind(timeout_seconds as i64)
            .bind(max_retries);

        if let Some(cursor) = cursor {
            query_builder = query_builder.bind(cursor);
        }

        query_builder = query_builder.bind(batch_size as i32);

        let records = query_builder
            .fetch_all(self.inner.readers())
            .await
            .map_err(|e| {
                tracing::error!("Database query failed for signing sessions cursor: {}", e);
                ApiError::database(format!(
                    "Failed to fetch processable signing sessions with cursor: {e}"
                ))
            })?;

        tracing::debug!(
            "Found {} processable signing sessions (cursor: {:?}, batch_size: {})",
            records.len(),
            cursor,
            batch_size
        );

        Ok(records)
    }

    /// Get all COMPLETED, non-expired keygen sessions where this enclave participates.
    /// These are long-lived sessions that need to be restored after gateway/enclave restart.
    /// An enclave participates if it is either:
    /// 1. The coordinator enclave for the session, OR
    /// 2. Has user keys stored from that keygen session (via user_keys.origin_keygen_session_id)
    pub async fn get_restorable_keygen_sessions_for_enclave(
        &self,
        enclave_id: u32,
    ) -> Result<Vec<KeygenSessionStatus>, ApiError> {
        // Get sessions where this enclave is either:
        // 1. The coordinator enclave, OR
        // 2. Has user keys that originated from this keygen session
        let enclave_id: i64 = enclave_id as i64;
        let rows = sqlx::query!(
            r#"
            SELECT DISTINCT ks.keygen_session_id, ks.status
            FROM keygen_sessions ks
            LEFT JOIN user_keys uk ON ks.keygen_session_id = uk.origin_keygen_session_id
            WHERE ks.status_name = 'completed'
              AND ks.restoration_failed_at IS NULL
              AND (ks.coordinator_enclave_id = $1 OR uk.enclave_id = $1)
            "#,
            enclave_id
        )
        .fetch_all(self.inner.readers())
        .await?;

        let mut sessions = Vec::new();
        for row in rows {
            let session_id_bytes = row
                .keygen_session_id
                .ok_or_else(|| ApiError::Serialization("Missing keygen_session_id".to_string()))?;
            let session_id = SessionId::try_from(session_id_bytes)
                .map_err(|e| ApiError::Serialization(format!("Invalid session ID: {e:?}")))?;
            let status_json = row.status;

            let mut status: KeygenSessionStatus =
                serde_json::from_str(&status_json).map_err(|e| {
                    ApiError::Serialization(format!("Failed to deserialize keygen status: {e}"))
                })?;

            // Load and merge participants
            let participants = self.get_keygen_participants(&session_id).await?;
            let participants_map: BTreeMap<UserId, ParticipantData> = participants
                .into_iter()
                .map(|p| (p.user_id.clone(), p))
                .collect();

            if let Err(e) = status.merge_participants(participants_map) {
                warn!(
                    "Failed to merge participants for session {}: {}",
                    session_id, e
                );
            }

            sessions.push(status);
        }

        debug!(
            "Found {} restorable keygen sessions for enclave {}",
            sessions.len(),
            enclave_id
        );

        Ok(sessions)
    }

    /// Record a failed restoration attempt for a keygen session. After
    /// `max_attempts` consecutive failures the session is permanently marked
    /// as unrestorable and excluded from future restore attempts. This
    /// prevents the gateway from blocking for 300s per session on every
    /// restart when the encrypted session secret can no longer be decrypted
    /// (e.g., after a key rotation where the original enclave keys are lost).
    pub async fn record_keygen_restoration_failure(
        &self,
        session_id: &SessionId,
        max_attempts: i64,
    ) -> Result<(), ApiError> {
        let session_id_bytes = session_id.uuid().as_bytes().to_vec();
        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();

                // Increment the attempt counter; if we hit the threshold, also set
                // restoration_failed_at so the session is excluded from future queries.
                sqlx::query!(
                    r#"
            UPDATE keygen_sessions
            SET restoration_attempts = restoration_attempts + 1,
                restoration_failed_at = CASE
                    WHEN restoration_attempts + 1 >= $1 THEN $2
                    ELSE restoration_failed_at
                END
            WHERE keygen_session_id = $3
              AND restoration_failed_at IS NULL
            "#,
                    max_attempts,
                    now,
                    session_id_bytes
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Get all ACTIVE (non-completed, non-failed) signing sessions for an enclave.
    /// These sessions will be reset and re-run from the beginning after restart.
    pub async fn get_active_signing_sessions_for_enclave(
        &self,
        enclave_id: u32,
    ) -> Result<Vec<SigningSessionStatus>, ApiError> {
        // Get signing sessions where this enclave has participants assigned
        // and the session is still active (not completed or failed)
        let enclave_id: i64 = enclave_id as i64;
        let rows = sqlx::query!(
            r#"
            SELECT DISTINCT ss.signing_session_id, ss.status
            FROM signing_sessions ss
            INNER JOIN signing_participants sp ON ss.signing_session_id = sp.signing_session_id
            INNER JOIN user_keys uk ON sp.user_key_id = uk.id
            WHERE ss.status_name NOT IN ('completed', 'failed')
              AND uk.enclave_id = $1
            "#,
            enclave_id
        )
        .fetch_all(self.inner.readers())
        .await?;

        let mut sessions = Vec::new();
        for row in rows {
            let status: SigningSessionStatus = serde_json::from_str(&row.status).map_err(|e| {
                ApiError::Serialization(format!("Failed to deserialize signing status: {e}"))
            })?;

            sessions.push(status);
        }

        debug!(
            "Found {} active signing sessions for enclave {}",
            sessions.len(),
            enclave_id
        );

        Ok(sessions)
    }

    /// Reset a signing session to CollectingParticipants state so it can be re-run.
    /// Called after enclave restart to allow the coordinator to re-process the session.
    pub async fn reset_signing_session_to_collecting(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<(), ApiError> {
        let signing_session_id = signing_session_id.clone();
        self.execute(move |connection, now| Box::pin(async move {
                // First get the current session to extract needed data
                let row = sqlx::query!(
                    "SELECT status FROM signing_sessions WHERE signing_session_id = $1",
                    signing_session_id
                )
                .fetch_optional(&mut *connection)
                .await?;

                let row = row.ok_or_else(|| {
                    ApiError::NotFound(format!("Signing session {} not found", signing_session_id))
                })?;

                let status_json: String = row.status;
                let current_status: SigningSessionStatus = serde_json::from_str(&status_json)
                    .map_err(|e| {
                        ApiError::Serialization(format!(
                            "Failed to deserialize signing status: {e}"
                        ))
                    })?;

                // Extract the data we need to create a new CollectingParticipants state
                // Note: Later states lose some fields, so we query approval data separately
                let new_status = match current_status {
                    SigningSessionStatus::CollectingParticipants(collecting) => {
                        // Already in collecting state - just clear enclave epochs
                        SigningSessionStatus::CollectingParticipants(
                            SigningCollectingParticipants {
                                required_enclave_epochs: BTreeMap::new(),
                                ..collecting
                            },
                        )
                    }
                    SigningSessionStatus::InitializingSession(init) => {
                        // InitializingSession has encrypted_session_secret but not approval fields
                        // Query approval data from signing_approvals table
                        let approved_participants: Vec<UserId> = sqlx::query_scalar!(
                            r#"SELECT user_id as "user_id: UserId" FROM signing_approvals WHERE signing_session_id = $1"#,
                            signing_session_id
                        )
                        .fetch_all(&mut *connection)
                        .await?;

                        // Get participants requiring approval from keygen session
                        let keygen_session_id = &init.keygen_session_id;
                        let participants_requiring_approval: Vec<UserId> = sqlx::query_scalar!(
                            r#"SELECT user_id as "user_id: UserId" FROM keygen_participants
                             WHERE keygen_session_id = $1 AND require_signing_approval = true"#,
                            keygen_session_id
                        )
                        .fetch_all(&mut *connection)
                        .await?;

                        SigningSessionStatus::CollectingParticipants(
                            SigningCollectingParticipants {
                                signing_session_id: init.signing_session_id,
                                signing_authorization: init.signing_authorization,
                                approval_signatures: init.approval_signatures,
                                keygen_session_id: init.keygen_session_id,
                                batch_items: init.batch_items,
                                expected_participants: init.expected_participants,
                                registered_participants: init.registered_participants,
                                coordinator_encrypted_private_key: init.coordinator_encrypted_private_key,
                                encrypted_session_secret: init.encrypted_session_secret,
                                created_at: init.created_at,
                                expires_at: init.expires_at,
                                required_enclave_epochs: BTreeMap::new(),
                                encrypted_taproot_tweak: init.encrypted_taproot_tweak,
                                participants_requiring_approval,
                                approved_participants,
                            },
                        )
                    }
                    SigningSessionStatus::DistributingNonces(_)
                    | SigningSessionStatus::FinalizingSignature(_) => {
                        // These states don't have encrypted_session_secret - need to query from
                        // the original signing session's enclave_encrypted_data
                        // For now, fail these sessions as they can't be safely reset
                        return Err(ApiError::BadRequest(format!(
                            "Cannot reset signing session {} from state {}. Session data lost during state transition.",
                            signing_session_id,
                            current_status.kind()
                        )));
                    }
                    SigningSessionStatus::Completed(_) | SigningSessionStatus::Failed(_) => {
                        // Should not be called for completed/failed sessions
                        return Err(ApiError::BadRequest(format!(
                            "Cannot reset completed or failed signing session {}",
                            signing_session_id
                        )));
                    }
                };

                let status_json = serde_json::to_string(&new_status).map_err(|e| {
                    ApiError::Serialization(format!("Failed to serialize signing status: {e}"))
                })?;

                let current_time = now.unix_timestamp();

                sqlx::query!(
                    r#"UPDATE signing_sessions
                     SET status = $1, status_name = 'collecting_participants', updated_at = $2
                     WHERE signing_session_id = $3"#,
                    status_json,
                    current_time,
                    signing_session_id
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            }))
            .await
    }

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
        self.retry_while_open(|| {
            let public_key = public_key.clone();
            let attestation_document = attestation_document.clone();
            self.execute(move |connection, now| Box::pin(async move {
                let current_time = now.unix_timestamp();
                let expires_at = current_time + cache_duration_secs;
                let public_key_value = public_key.unwrap_or_else(|| "unavailable".to_string());
                let enclave_id_i32 = enclave_id as i32;
                let attestation_doc = attestation_document.unwrap_or_default();
                let key_epoch = key_epoch.unwrap_or(1);
                let key_generation_time = key_generation_time.unwrap_or(0);
                let startup_time = startup_time.unwrap_or(current_time);
                let active_sessions = active_sessions.unwrap_or(0);

                sqlx::query!(
                    r#"INSERT INTO enclave_public_keys (enclave_id, public_key, cached_at, expires_at, is_healthy,
                                                    attestation_document, key_epoch, key_generation_time, startup_time, active_sessions)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                     ON CONFLICT(enclave_id) DO UPDATE SET
                         public_key = CASE WHEN excluded.public_key != 'unavailable' THEN excluded.public_key ELSE enclave_public_keys.public_key END,
                         cached_at = excluded.cached_at,
                         expires_at = excluded.expires_at,
                         is_healthy = excluded.is_healthy,
                         attestation_document = COALESCE(excluded.attestation_document, enclave_public_keys.attestation_document),
                         key_epoch = COALESCE(excluded.key_epoch, enclave_public_keys.key_epoch),
                         key_generation_time = COALESCE(excluded.key_generation_time, enclave_public_keys.key_generation_time),
                         startup_time = COALESCE(excluded.startup_time, enclave_public_keys.startup_time),
                         active_sessions = COALESCE(excluded.active_sessions, enclave_public_keys.active_sessions)"#,
                    enclave_id_i32,
                    public_key_value,
                    current_time,
                    expires_at,
                    is_healthy,
                    attestation_doc,
                    key_epoch,
                    key_generation_time,
                    startup_time,
                    active_sessions
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            }))
        })
        .await
    }

    pub async fn get_enclave_health(
        &self,
        enclave_id: u32,
    ) -> Result<Option<EnclaveHealthInfo>, ApiError> {
        let row = sqlx::query_as::<_, EnclaveHealthInfo>(
            r#"SELECT enclave_id, public_key, cached_at, expires_at, is_healthy,
                    COALESCE(attestation_document, '') as attestation_document,
                    COALESCE(key_epoch, 1) as key_epoch,
                    COALESCE(key_generation_time, 0) as key_generation_time,
                    COALESCE(startup_time, 0) as startup_time,
                    COALESCE(active_sessions, 0) as active_sessions
             FROM enclave_public_keys
             WHERE enclave_id = ?"#,
        )
        .bind(enclave_id as i32)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    pub async fn get_all_enclave_health(&self) -> Result<Vec<EnclaveHealthInfo>, ApiError> {
        let rows = sqlx::query_as::<_, EnclaveHealthInfo>(
            r#"SELECT enclave_id, public_key, cached_at, expires_at, is_healthy,
                    COALESCE(attestation_document, '') as attestation_document,
                    COALESCE(key_epoch, 1) as key_epoch,
                    COALESCE(key_generation_time, 0) as key_generation_time,
                    COALESCE(startup_time, 0) as startup_time,
                    COALESCE(active_sessions, 0) as active_sessions
             FROM enclave_public_keys
             ORDER BY enclave_id"#,
        )
        .fetch_all(self.inner.readers())
        .await?;

        Ok(rows)
    }

    pub async fn invalidate_enclave_cache(&self, enclave_id: u32) -> Result<(), ApiError> {
        self.execute(move |connection, now| {
            Box::pin(async move {
                let current_time = now.unix_timestamp();
                let enclave_id_i32 = enclave_id as i32;

                sqlx::query!(
                    r#"UPDATE enclave_public_keys
                     SET expires_at = $1
                     WHERE enclave_id = $2"#,
                    current_time,
                    enclave_id_i32
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    pub async fn approve_signing_session(
        &self,
        signing_session_id: &SessionId,
        user_id: &UserId,
        approval: &ParticipantApproval,
    ) -> Result<(), ApiError> {
        let signing_session_id = signing_session_id.clone();
        let user_id = user_id.clone();
        let approval = approval.clone();
        self.execute(move |connection, now| Box::pin(async move {
                let current_time = now.unix_timestamp();
                let current_time_u64 = unix_timestamp_u64(now)?;
                let status: String = sqlx::query_scalar(
                    "SELECT status FROM signing_sessions WHERE signing_session_id = ?",
                )
                .bind(&signing_session_id)
                .fetch_optional(&mut *connection)
                .await?
                .ok_or_else(|| ApiError::not_found("Signing session not found"))?;
                let session = match serde_json::from_str::<SigningSessionStatus>(&status)? {
                    SigningSessionStatus::CollectingParticipants(s) => s,
                    _ => return Err(ApiError::conflict("Signing session is not accepting approvals")),
                };
                if session.expires_at <= current_time_u64 {
                    return Err(ApiError::conflict("Signing session has expired"));
                }
                if approval.user_id != user_id {
                    return Err(ApiError::bad_request("Approval participant does not match request path"));
                }
                let participant = session.registered_participants.get(&user_id)
                    .ok_or_else(|| ApiError::unauthorized("Participant does not belong to signing session"))?;
                approval.verify(
                    &participant.auth_pubkey,
                    &session.keygen_session_id,
                    &signing_session_id,
                    &crate::session::signing::enclave_batch_items(&session.batch_items),
                    current_time_u64,
                ).map_err(|e| ApiError::unauthorized(format!("Invalid batch approval: {e}")))?;
                let proof = serde_json::to_string(&approval)?;
                sqlx::query(
                    "INSERT INTO signing_approvals (signing_session_id, user_id, approved_at, \
                     user_signature_validated, session_signature_validated, approval_proof) \
                     VALUES (?, ?, ?, 1, 1, ?) ON CONFLICT(signing_session_id, user_id) DO UPDATE SET \
                     approved_at = excluded.approved_at, approval_proof = excluded.approval_proof",
                )
                .bind(&signing_session_id)
                .bind(&user_id)
                .bind(current_time)
                .bind(&proof)
                .execute(&mut *connection)
                .await?;
                Ok(())
            }))
            .await
    }

    async fn get_participants_requiring_approval(
        &self,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<UserId>, ApiError> {
        let user_ids: Vec<UserId> = sqlx::query_scalar!(
            r#"SELECT user_id as "user_id: UserId" FROM keygen_participants
             WHERE keygen_session_id = $1 AND require_signing_approval = true"#,
            keygen_session_id
        )
        .fetch_all(self.inner.readers())
        .await?;

        Ok(user_ids)
    }

    async fn get_signing_session_approvals(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Vec<ParticipantApproval>, ApiError> {
        let proofs: Vec<String> = sqlx::query_scalar(
            "SELECT approval_proof FROM signing_approvals WHERE signing_session_id = ?",
        )
        .bind(signing_session_id)
        .fetch_all(self.inner.readers())
        .await?;
        proofs
            .into_iter()
            .map(|proof| serde_json::from_str(&proof).map_err(ApiError::from))
            .collect()
    }

    pub async fn store_enclave_master_key(
        &self,
        enclave_id: EnclaveId,
        kms_encrypted_dek: &[u8],
        encrypted_private_key: &[u8],
        kms_key_id: &str,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            let kms_encrypted_dek = kms_encrypted_dek.to_vec();
            let encrypted_private_key = encrypted_private_key.to_vec();
            let kms_key_id = kms_key_id.to_string();
            self.execute(move |connection, _| {
                Box::pin(async move {
                    let enclave_id: i64 = enclave_id.into();

                    sqlx::query!(
                        r#"INSERT INTO enclave_master_keys (
                        enclave_id, kms_encrypted_dek, encrypted_private_key, kms_key_id
                    ) VALUES ($1, $2, $3, $4)
                    ON CONFLICT(enclave_id) DO UPDATE SET
                        kms_encrypted_dek = excluded.kms_encrypted_dek,
                        encrypted_private_key = excluded.encrypted_private_key,
                        kms_key_id = excluded.kms_key_id,
                        key_epoch = key_epoch + 1"#,
                        enclave_id,
                        kms_encrypted_dek,
                        encrypted_private_key,
                        kms_key_id
                    )
                    .execute(&mut *connection)
                    .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    /// Uses runtime query_as for custom FromRow type
    pub async fn get_enclave_master_key(
        &self,
        enclave_id: EnclaveId,
    ) -> Result<Option<EnclaveMasterKeyRecord>, ApiError> {
        let row = sqlx::query_as::<_, EnclaveMasterKeyRecord>(
            r#"SELECT kms_encrypted_dek, encrypted_private_key, kms_key_id, key_epoch
             FROM enclave_master_keys
             WHERE enclave_id = ?"#,
        )
        .bind(i64::from(enclave_id))
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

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
        let key_id = key_id.clone();
        let user_id = user_id.clone();
        let enclave_key_epoch_i64 = enclave_key_epoch as i64;
        let auth_pubkey = auth_pubkey.to_vec();

        self.execute(move |connection, now| Box::pin(async move {
                let now = now.unix_timestamp();
                let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_keys WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_imports WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_stores WHERE key_id = ?)")
                    .bind(&key_id).bind(&key_id).bind(&key_id).fetch_one(&mut *connection).await?;
                if exists {
                    return Err(ApiError::conflict("Key ID is already claimed"));
                }
                let inserted = sqlx::query(
                    r#"INSERT INTO reserved_key_slots (
                        key_id, user_id, enclave_id, enclave_key_epoch, reserved_at, expires_at, auth_pubkey
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING"#,
                )
                .bind(key_id).bind(user_id).bind(enclave_id).bind(enclave_key_epoch_i64)
                .bind(now).bind(expires_at).bind(auth_pubkey)
                .execute(&mut *connection)
                .await?;
                if inserted.rows_affected() != 1 {
                    return Err(ApiError::conflict("Key ID is already reserved"));
                }
                Ok(())
            }))
            .await
    }

    /// Get a reserved key slot
    pub async fn get_reserved_key_slot(
        &self,
        key_id: &KeyId,
    ) -> Result<Option<ReservedKeySlot>, ApiError> {
        let row = sqlx::query_as::<_, ReservedKeySlot>(
            r#"SELECT key_id, user_id, enclave_id, enclave_key_epoch, reserved_at, expires_at, auth_pubkey
             FROM reserved_key_slots
             WHERE key_id = ? AND expires_at > ?"#,
        )
        .bind(key_id)
        .bind(DbUtils::current_timestamp())
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// Delete a reserved key slot (after successful import or expiry cleanup)
    pub async fn delete_reserved_key_slot(&self, key_id: &KeyId) -> Result<(), ApiError> {
        let key_id = key_id.clone();
        self.execute(move |connection, _| {
            Box::pin(async move {
                sqlx::query!(
                    r#"DELETE FROM reserved_key_slots WHERE key_id = $1"#,
                    key_id
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Store a user key
    pub async fn store_user_key(&self, params: StoreUserKeyParams<'_>) -> Result<i64, ApiError> {
        let user_id = params.user_id.clone();
        let key_id = params.key_id.clone();
        let enclave_id = params.enclave_id;
        let enclave_key_epoch_i64 = params.enclave_key_epoch as i64;
        let encrypted_private_key = params.encrypted_private_key.to_vec();
        let auth_pubkey = params.auth_pubkey.to_vec();
        let origin_keygen_session_id = params.origin_keygen_session_id.cloned();

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();
                let result = sqlx::query!(
                    r#"INSERT INTO user_keys (
                        user_id, key_id, enclave_id, enclave_key_epoch,
                        encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                        created_at, updated_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                    RETURNING id"#,
                    user_id,
                    key_id,
                    enclave_id,
                    enclave_key_epoch_i64,
                    encrypted_private_key,
                    auth_pubkey,
                    origin_keygen_session_id,
                    now,
                    now
                )
                .fetch_one(&mut *connection)
                .await?;

                result
                    .id
                    .ok_or_else(|| ApiError::database("No id returned from insert".to_string()))
            })
        })
        .await
    }

    /// Get a user key by key_id
    pub async fn get_user_key(&self, key_id: &KeyId) -> Result<Option<UserKey>, ApiError> {
        let row = sqlx::query_as::<_, UserKey>(
            r#"SELECT id, user_id, key_id, enclave_id, enclave_key_epoch,
                    encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                    created_at, updated_at
             FROM user_keys
             WHERE key_id = ?"#,
        )
        .bind(key_id)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// Get a user key by user_id and key_id
    pub async fn get_user_key_by_user_and_key(
        &self,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<Option<UserKey>, ApiError> {
        let row = sqlx::query_as::<_, UserKey>(
            r#"SELECT id, user_id, key_id, enclave_id, enclave_key_epoch,
                    encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                    created_at, updated_at
             FROM user_keys
             WHERE user_id = ? AND key_id = ?"#,
        )
        .bind(user_id)
        .bind(key_id)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// List all keys for a user
    pub async fn list_user_keys(&self, user_id: &UserId) -> Result<Vec<UserKey>, ApiError> {
        let rows = sqlx::query_as::<_, UserKey>(
            r#"SELECT id, user_id, key_id, enclave_id, enclave_key_epoch,
                    encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                    created_at, updated_at
             FROM user_keys
             WHERE user_id = ?
             ORDER BY created_at DESC"#,
        )
        .bind(user_id)
        .fetch_all(self.inner.readers())
        .await?;

        Ok(rows)
    }

    /// Delete a user key and its associated signing sessions atomically
    pub async fn delete_user_key(
        &self,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<bool, ApiError> {
        let user_id = user_id.clone();
        let key_id = key_id.clone();

        self.execute(move |connection, _| {
            Box::pin(async move {
                // First get the user_key id to delete associated signing sessions
                let user_key_row: Option<(i64,)> = sqlx::query_as(
                    r#"SELECT id FROM user_keys WHERE user_id = $1 AND key_id = $2"#,
                )
                .bind(&user_id)
                .bind(&key_id)
                .fetch_optional(&mut *connection)
                .await?;

                if let Some((user_key_id,)) = user_key_row {
                    // Delete associated single signing sessions first
                    sqlx::query(r#"DELETE FROM single_signing_sessions WHERE user_key_id = $1"#)
                        .bind(user_key_id)
                        .execute(&mut *connection)
                        .await?;

                    // Now delete the user key
                    let result = sqlx::query(r#"DELETE FROM user_keys WHERE id = $1"#)
                        .bind(user_key_id)
                        .execute(&mut *connection)
                        .await?;

                    Ok(result.rows_affected() > 0)
                } else {
                    Ok(false)
                }
            })
        })
        .await
    }

    /// Get stored single-signer keys for restoration. Registration envelopes are
    /// restored through the keygen protocol, which verifies their slot proofs.
    pub async fn get_user_keys_for_enclave(
        &self,
        enclave_id: EnclaveId,
    ) -> Result<Vec<UserKey>, ApiError> {
        let rows = sqlx::query_as::<_, UserKey>(
            r#"SELECT id, user_id, key_id, enclave_id, enclave_key_epoch,
                    encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                    created_at, updated_at
             FROM user_keys
             WHERE enclave_id = ?
               AND NOT EXISTS (
                   SELECT 1 FROM keygen_participants kp WHERE kp.user_key_id = user_keys.id
               )"#,
        )
        .bind(enclave_id)
        .fetch_all(self.inner.readers())
        .await?;

        Ok(rows)
    }

    /// Create a single signing session
    pub async fn create_single_signing_session(
        &self,
        params: CreateSingleSigningParams<'_>,
    ) -> Result<(), ApiError> {
        let signing_session_id = params.signing_session_id.clone();
        let user_key_id = params.user_key_id;
        let encrypted_message = params.encrypted_message.to_vec();
        let encrypted_session_secret = params.encrypted_session_secret.to_vec();
        let signature_type = params.signature_type.to_string();
        let approval_signature = params.approval_signature.to_vec();
        let approval_timestamp = params.approval_timestamp;
        let expires_at = params.expires_at;

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();
                sqlx::query!(
                    r#"INSERT INTO single_signing_sessions (
                        signing_session_id, user_key_id, status_name,
                        encrypted_message, encrypted_session_secret, signature_type,
                        approval_signature, approval_timestamp,
                        created_at, updated_at, expires_at
                    ) VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8, $9, $10)"#,
                    signing_session_id,
                    user_key_id,
                    encrypted_message,
                    encrypted_session_secret,
                    signature_type,
                    approval_signature,
                    approval_timestamp,
                    now,
                    now,
                    expires_at
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Get a single signing session
    pub async fn get_single_signing_session(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<Option<SingleSigningSession>, ApiError> {
        let row = sqlx::query_as::<_, SingleSigningSession>(
            r#"SELECT ss.signing_session_id, ss.user_key_id, ss.status_name,
                    ss.encrypted_message, ss.encrypted_session_secret,
                    ss.encrypted_signature, ss.signature_type,
                    ss.approval_signature, ss.approval_timestamp,
                    ss.created_at, ss.updated_at, ss.completed_at, ss.expires_at,
                    ss.error_message, ss.processing_started_at, ss.last_processing_attempt,
                    ss.retry_count,
                    uk.user_id, uk.key_id, uk.enclave_id, uk.auth_pubkey
             FROM single_signing_sessions ss
             JOIN user_keys uk ON ss.user_key_id = uk.id
             WHERE ss.signing_session_id = ?"#,
        )
        .bind(signing_session_id)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// Update single signing session with result
    pub async fn update_single_signing_result(
        &self,
        signing_session_id: &SessionId,
        encrypted_signature: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<(), ApiError> {
        let status = if encrypted_signature.is_some() {
            "completed"
        } else {
            "failed"
        };

        self.retry_while_open(|| {
            let signing_session_id = signing_session_id.clone();
            let encrypted_signature = encrypted_signature.map(|s| s.to_string());
            let error_message = error_message.map(|s| s.to_string());
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let now = now.unix_timestamp();
                    sqlx::query!(
                        r#"UPDATE single_signing_sessions
                     SET status_name = $1, encrypted_signature = $2, error_message = $3,
                         completed_at = $4, updated_at = $5
                     WHERE signing_session_id = $6"#,
                        status,
                        encrypted_signature,
                        error_message,
                        now,
                        now,
                        signing_session_id
                    )
                    .execute(&mut *connection)
                    .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    /// Get processable single signing sessions
    pub async fn get_processable_single_signing_sessions(
        &self,
        limit: i64,
    ) -> Result<Vec<SingleSigningSession>, ApiError> {
        let now = DbUtils::current_timestamp();
        let rows = sqlx::query_as::<_, SingleSigningSession>(
            r#"SELECT ss.signing_session_id, ss.user_key_id, ss.status_name,
                    ss.encrypted_message, ss.encrypted_session_secret,
                    ss.encrypted_signature, ss.signature_type,
                    ss.approval_signature, ss.approval_timestamp,
                    ss.created_at, ss.updated_at, ss.completed_at, ss.expires_at,
                    ss.error_message, ss.processing_started_at, ss.last_processing_attempt,
                    ss.retry_count,
                    uk.user_id, uk.key_id, uk.enclave_id, uk.auth_pubkey
             FROM single_signing_sessions ss
             JOIN user_keys uk ON ss.user_key_id = uk.id
             WHERE ss.status_name = 'pending'
               AND ss.expires_at > ?
             ORDER BY ss.created_at ASC
             LIMIT ?"#,
        )
        .bind(now)
        .bind(limit)
        .fetch_all(self.inner.readers())
        .await?;

        Ok(rows)
    }

    /// Mark single signing session as processing
    pub async fn mark_single_signing_processing(
        &self,
        signing_session_id: &SessionId,
    ) -> Result<(), ApiError> {
        let signing_session_id = signing_session_id.clone();

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();
                sqlx::query!(
                    r#"UPDATE single_signing_sessions
                     SET status_name = 'processing', processing_started_at = $1,
                         last_processing_attempt = $2, updated_at = $3
                     WHERE signing_session_id = $4"#,
                    now,
                    now,
                    now,
                    signing_session_id
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Atomically move a reserved key slot to pending key import
    /// Uses a transaction to ensure atomicity
    pub async fn move_reserved_to_pending_import(
        &self,
        key_id: &KeyId,
        encrypted_private_key: &[u8],
        auth_pubkey: &[u8],
        expires_at: i64,
    ) -> Result<(), ApiError> {
        let key_id = key_id.clone();
        let encrypted_private_key = encrypted_private_key.to_vec();
        let auth_pubkey = auth_pubkey.to_vec();

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();

                // SELECT + INSERT in one statement using CTE
                let result = sqlx::query(
                    r#"WITH source AS (
                        SELECT key_id, user_id, enclave_id, enclave_key_epoch
                        FROM reserved_key_slots
                        WHERE key_id = $1 AND auth_pubkey = $3 AND expires_at > $4
                    )
                    INSERT INTO pending_key_imports (
                        key_id, user_id, enclave_id, enclave_key_epoch,
                        encrypted_private_key, auth_pubkey, status_name,
                        created_at, updated_at, expires_at
                    )
                    SELECT key_id, user_id, enclave_id, enclave_key_epoch,
                           $2, $3, 'pending', $4, $5, $6
                    FROM source"#,
                )
                .bind(&key_id)
                .bind(&encrypted_private_key)
                .bind(&auth_pubkey)
                .bind(now)
                .bind(now)
                .bind(expires_at)
                .execute(&mut *connection)
                .await?;

                if result.rows_affected() == 0 {
                    return Err(ApiError::NotFound(format!(
                        "Reserved key slot {} not found",
                        key_id
                    )));
                }

                // DELETE from source
                sqlx::query(r#"DELETE FROM reserved_key_slots WHERE key_id = $1"#)
                    .bind(&key_id)
                    .execute(&mut *connection)
                    .await?;

                Ok(())
            })
        })
        .await
    }

    /// Create a pending key import record
    pub async fn create_pending_key_import(
        &self,
        params: CreatePendingKeyImportParams<'_>,
    ) -> Result<(), ApiError> {
        let key_id = params.key_id.clone();
        let user_id = params.user_id.clone();
        let enclave_id = params.enclave_id;
        let encrypted_private_key = params.encrypted_private_key.to_vec();
        let auth_pubkey = params.auth_pubkey.to_vec();
        let expires_at = params.expires_at;
        let enclave_key_epoch_i64 = params.enclave_key_epoch as i64;

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();
                sqlx::query!(
                    r#"INSERT INTO pending_key_imports (
                        key_id, user_id, enclave_id, enclave_key_epoch,
                        encrypted_private_key, auth_pubkey, status_name,
                        created_at, updated_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)"#,
                    key_id,
                    user_id,
                    enclave_id,
                    enclave_key_epoch_i64,
                    encrypted_private_key,
                    auth_pubkey,
                    now,
                    now,
                    expires_at
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Get a pending key import by key_id
    pub async fn get_pending_key_import(
        &self,
        key_id: &KeyId,
    ) -> Result<Option<PendingKeyImport>, ApiError> {
        let row = sqlx::query_as::<_, PendingKeyImport>(
            r#"SELECT * FROM pending_key_imports WHERE key_id = ?"#,
        )
        .bind(key_id)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// Get processable pending key imports (for coordinator)
    pub async fn get_processable_pending_key_imports(
        &self,
        limit: i64,
    ) -> Result<Vec<PendingKeyImport>, ApiError> {
        let now = DbUtils::current_timestamp();

        let rows = sqlx::query_as::<_, PendingKeyImport>(
            r#"SELECT * FROM pending_key_imports
             WHERE status_name = 'pending'
               AND expires_at > ?
             ORDER BY created_at ASC
             LIMIT ?"#,
        )
        .bind(now)
        .bind(limit)
        .fetch_all(self.inner.readers())
        .await?;

        Ok(rows)
    }

    /// Mark pending key import as processing
    pub async fn mark_pending_key_import_processing(&self, key_id: &KeyId) -> Result<(), ApiError> {
        let key_id = key_id.clone();

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();
                sqlx::query!(
                    r#"UPDATE pending_key_imports
                     SET status_name = 'processing', processing_started_at = ?,
                         last_processing_attempt = ?, updated_at = ?
                     WHERE key_id = ?"#,
                    now,
                    now,
                    now,
                    key_id
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Complete pending key import - atomically move to user_keys table
    /// Uses CTE for SELECT+INSERT, then DELETE, in a transaction
    pub async fn complete_pending_key_import(&self, key_id: &KeyId) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            let key_id = key_id.clone();
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let now = now.unix_timestamp();

                    // SELECT + INSERT in one statement using CTE
                    let result = sqlx::query(
                        r#"WITH source AS (
                        SELECT user_id, key_id, enclave_id, enclave_key_epoch,
                               encrypted_private_key, auth_pubkey
                        FROM pending_key_imports
                        WHERE key_id = $1
                    )
                    INSERT INTO user_keys (
                        user_id, key_id, enclave_id, enclave_key_epoch,
                        encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                        created_at, updated_at
                    )
                    SELECT user_id, key_id, enclave_id, enclave_key_epoch,
                           encrypted_private_key, auth_pubkey, NULL, $2, $3
                    FROM source"#,
                    )
                    .bind(&key_id)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *connection)
                    .await?;

                    if result.rows_affected() == 0 {
                        return Err(ApiError::NotFound(format!(
                            "Pending key import {} not found",
                            key_id
                        )));
                    }

                    // DELETE from source
                    sqlx::query(r#"DELETE FROM pending_key_imports WHERE key_id = $1"#)
                        .bind(&key_id)
                        .execute(&mut *connection)
                        .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    /// Fail pending key import with error message
    pub async fn fail_pending_key_import(
        &self,
        key_id: &KeyId,
        error_message: &str,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            let key_id = key_id.clone();
            let error_message = error_message.to_string();
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let now = now.unix_timestamp();
                    sqlx::query!(
                        r#"UPDATE pending_key_imports
                     SET status_name = 'failed', error_message = ?, updated_at = ?
                     WHERE key_id = ?"#,
                        error_message,
                        now,
                        key_id
                    )
                    .execute(&mut *connection)
                    .await?;

                    Ok(())
                })
            })
        })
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
        let key_id = key_id.clone();
        let user_id = user_id.clone();
        let keygen_session_id = keygen_session_id.clone();
        let authorization = authorization.to_owned();

        self.execute(move |connection, now| Box::pin(async move {
                let now = now.unix_timestamp();
                let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_keys WHERE key_id = ? UNION ALL SELECT 1 FROM reserved_key_slots WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_imports WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_stores WHERE key_id = ?)")
                    .bind(&key_id).bind(&key_id).bind(&key_id).bind(&key_id)
                    .fetch_one(&mut *connection).await?;
                if exists {
                    return Err(ApiError::conflict("Destination key ID is already claimed"));
                }
                sqlx::query(
                    r#"INSERT INTO pending_key_stores (
                        key_id, user_id, keygen_session_id, enclave_id, status_name,
                        created_at, updated_at, expires_at, authorization
                    ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?)"#,
                )
                .bind(key_id).bind(user_id).bind(keygen_session_id).bind(enclave_id)
                .bind(now).bind(now).bind(expires_at).bind(authorization)
                .execute(&mut *connection)
                .await?;
                Ok(())
            }))
            .await
    }

    /// Get a pending key store by key_id
    pub async fn get_pending_key_store(
        &self,
        key_id: &KeyId,
    ) -> Result<Option<PendingKeyStore>, ApiError> {
        let row = sqlx::query_as::<_, PendingKeyStore>(
            r#"SELECT * FROM pending_key_stores WHERE key_id = ?"#,
        )
        .bind(key_id)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// Get processable pending key stores (for coordinator)
    pub async fn get_processable_pending_key_stores(
        &self,
        limit: i64,
    ) -> Result<Vec<PendingKeyStore>, ApiError> {
        let now = DbUtils::current_timestamp();

        let rows = sqlx::query_as::<_, PendingKeyStore>(
            r#"SELECT * FROM pending_key_stores
             WHERE status_name = 'pending'
               AND expires_at > ?
             ORDER BY created_at ASC
             LIMIT ?"#,
        )
        .bind(now)
        .bind(limit)
        .fetch_all(self.inner.readers())
        .await?;

        Ok(rows)
    }

    /// Mark pending key store as processing
    pub async fn mark_pending_key_store_processing(&self, key_id: &KeyId) -> Result<(), ApiError> {
        let key_id = key_id.clone();

        self.execute(move |connection, now| {
            Box::pin(async move {
                let now = now.unix_timestamp();
                sqlx::query!(
                    r#"UPDATE pending_key_stores
                     SET status_name = 'processing', processing_started_at = ?,
                         last_processing_attempt = ?, updated_at = ?
                     WHERE key_id = ?"#,
                    now,
                    now,
                    now,
                    key_id
                )
                .execute(&mut *connection)
                .await?;

                Ok(())
            })
        })
        .await
    }

    /// Complete pending key store - atomically store encrypted key from enclave response
    /// Uses CTE for SELECT+INSERT, then DELETE, in a transaction
    pub async fn complete_pending_key_store(
        &self,
        key_id: &KeyId,
        encrypted_private_key: &[u8],
        auth_pubkey: &[u8],
        enclave_key_epoch: u64,
    ) -> Result<(), ApiError> {
        let enclave_key_epoch_i64 = enclave_key_epoch as i64;

        self.retry_while_open(|| {
            let key_id = key_id.clone();
            let encrypted_private_key = encrypted_private_key.to_vec();
            let auth_pubkey = auth_pubkey.to_vec();
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let now = now.unix_timestamp();

                    // SELECT + INSERT in one statement using CTE
                    let result = sqlx::query(
                        r#"WITH source AS (
                        SELECT user_id, key_id, enclave_id, keygen_session_id
                        FROM pending_key_stores
                        WHERE key_id = $1
                    )
                    INSERT INTO user_keys (
                        user_id, key_id, enclave_id, enclave_key_epoch,
                        encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                        created_at, updated_at
                    )
                    SELECT user_id, key_id, enclave_id, $2,
                           $3, $4, keygen_session_id, $5, $6
                    FROM source"#,
                    )
                    .bind(&key_id)
                    .bind(enclave_key_epoch_i64)
                    .bind(&encrypted_private_key)
                    .bind(&auth_pubkey)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *connection)
                    .await?;

                    if result.rows_affected() == 0 {
                        return Err(ApiError::NotFound(format!(
                            "Pending key store {} not found",
                            key_id
                        )));
                    }

                    // DELETE from source
                    sqlx::query(r#"DELETE FROM pending_key_stores WHERE key_id = $1"#)
                        .bind(&key_id)
                        .execute(&mut *connection)
                        .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    /// Fail pending key store with error message
    pub async fn fail_pending_key_store(
        &self,
        key_id: &KeyId,
        error_message: &str,
    ) -> Result<(), ApiError> {
        self.retry_while_open(|| {
            let key_id = key_id.clone();
            let error_message = error_message.to_string();
            self.execute(move |connection, now| {
                Box::pin(async move {
                    let now = now.unix_timestamp();
                    sqlx::query!(
                        r#"UPDATE pending_key_stores
                     SET status_name = 'failed', error_message = ?, updated_at = ?
                     WHERE key_id = ?"#,
                        error_message,
                        now,
                        key_id
                    )
                    .execute(&mut *connection)
                    .await?;

                    Ok(())
                })
            })
        })
        .await
    }

    /// Get key operation status (checks both pending tables and user_keys)
    ///
    /// Completing an import or keygen store moves its row from a pending table
    /// into user_keys in one transaction. Separate reads per table can straddle
    /// that commit and find the row in neither, so one statement reads all three
    /// tables from a single snapshot.
    pub async fn get_key_operation_status(
        &self,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<Option<KeyOperationStatus>, ApiError> {
        let row = sqlx::query_as::<_, KeyOperationStatus>(
            r#"SELECT enclave_id, key_id, user_id, status, error_message, created_at, auth_pubkey
             FROM (
                 SELECT 0 AS source, enclave_id, key_id, user_id, 'completed' AS status,
                        NULL AS error_message, created_at, auth_pubkey
                 FROM user_keys
                 WHERE user_id = ? AND key_id = ?
                 UNION ALL
                 SELECT 1, enclave_id, key_id, user_id, status_name,
                        error_message, created_at, auth_pubkey
                 FROM pending_key_imports
                 WHERE user_id = ? AND key_id = ?
                 UNION ALL
                 SELECT 2, ps.enclave_id, ps.key_id, ps.user_id, ps.status_name,
                        ps.error_message, ps.created_at, uk.auth_pubkey
                 FROM pending_key_stores ps
                 LEFT JOIN keygen_participants kp
                   ON kp.keygen_session_id = ps.keygen_session_id AND kp.user_id = ps.user_id
                 LEFT JOIN user_keys uk ON uk.id = kp.user_key_id
                 WHERE ps.user_id = ? AND ps.key_id = ?
             )
             ORDER BY source
             LIMIT 1"#,
        )
        .bind(user_id)
        .bind(key_id)
        .bind(user_id)
        .bind(key_id)
        .bind(user_id)
        .bind(key_id)
        .fetch_optional(self.inner.readers())
        .await?;

        Ok(row)
    }

    /// List keygen sessions, optionally limited to most recent
    pub async fn list_keygen_sessions(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<KeygenSessionStatus>, ApiError> {
        let limit_clause = limit.map(|l| format!(" LIMIT {}", l)).unwrap_or_default();

        let query = format!(
            "SELECT keygen_session_id, status FROM keygen_sessions ORDER BY created_at DESC{}",
            limit_clause
        );

        let rows = sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(query))
            .fetch_all(self.inner.readers())
            .await?;

        let mut sessions = Vec::with_capacity(rows.len());
        for (session_id_str, status_json) in rows {
            let session_id: SessionId = SessionId::parse(&session_id_str)
                .map_err(|e| ApiError::Serialization(format!("Failed to parse session ID: {e}")))?;

            let mut status: KeygenSessionStatus =
                serde_json::from_str(&status_json).map_err(|e| {
                    ApiError::Serialization(format!("Failed to deserialize keygen status: {e}"))
                })?;

            // Load and merge participants
            let participants = self.get_keygen_participants(&session_id).await?;
            let participants_map: BTreeMap<UserId, ParticipantData> = participants
                .into_iter()
                .map(|p| (p.user_id.clone(), p))
                .collect();

            if let Err(e) = status.merge_participants(participants_map) {
                warn!(
                    "Failed to merge participants for session {}: {}",
                    session_id, e
                );
            }

            sessions.push(status);
        }

        Ok(sessions)
    }

    /// List signing sessions, optionally limited to most recent
    pub async fn list_signing_sessions(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<SigningSessionStatus>, ApiError> {
        let limit_clause = limit.map(|l| format!(" LIMIT {}", l)).unwrap_or_default();

        let query = format!(
            "SELECT signing_session_id, status FROM signing_sessions ORDER BY created_at DESC{}",
            limit_clause
        );

        let rows = sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(query))
            .fetch_all(self.inner.readers())
            .await?;

        let mut sessions = Vec::with_capacity(rows.len());
        for (session_id_str, status_json) in rows {
            let _session_id: SessionId = SessionId::parse(&session_id_str)
                .map_err(|e| ApiError::Serialization(format!("Failed to parse session ID: {e}")))?;

            let status: SigningSessionStatus = serde_json::from_str(&status_json).map_err(|e| {
                ApiError::Serialization(format!("Failed to deserialize signing status: {e}"))
            })?;

            sessions.push(status);
        }

        Ok(sessions)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DatabaseConfig;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::TempDir;

    async fn create_test_db() -> (Database, TempDir) {
        let temp_dir = TempDir::new().expect("Failed to create temp directory for tests");
        let db_path = temp_dir.path().join("test.db");

        let config = DatabaseConfig {
            path: db_path.to_string_lossy().to_string(),
            max_connections: 5,
            connection_timeout_secs: 5,
            idle_timeout_secs: Some(60),
            enable_wal_mode: Some(true),
        };

        let db = Database::new(&config)
            .await
            .expect("Failed to create test database");
        (db, temp_dir)
    }

    #[tokio::test]
    async fn test_session_storage() {
        let (db, _temp_dir) = create_test_db().await;
        db.health_check()
            .await
            .expect("Database health check should pass");
        db.integrity_check()
            .await
            .expect("Database integrity check should pass");
    }

    #[tokio::test]
    async fn test_database_stats() {
        let (db, _temp_dir) = create_test_db().await;

        let stats = db
            .get_stats()
            .await
            .expect("Should be able to get database stats");

        assert_eq!(stats.total_sessions, 0);
        assert_eq!(stats.active_sessions, 0);
        assert_eq!(stats.total_participants, 0);
    }

    #[tokio::test]
    async fn registration_envelopes_do_not_enter_single_key_restoration() {
        let (db, _temp_dir) = create_test_db().await;
        let enclave_id = EnclaveId::from(1);
        let user_id = UserId::new_v7();
        let session_id = SessionId::new_v7();
        let seed_session_id = session_id.clone();
        db.execute(move |connection, _| Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(&mut *connection).await?;
            sqlx::query("INSERT INTO keygen_sessions (keygen_session_id, status_name, created_at, expires_at, expected_participants, status) VALUES (?, 'completed', 0, 1, '[]', '{}')")
                .bind(&seed_session_id).execute(&mut *connection).await?;
            Ok(())
        })).await.unwrap();

        let registration_key_id = KeyId::new_v7();
        let stored_key_id = KeyId::new_v7();
        let imported_key_id = KeyId::new_v7();
        for (key_id, origin) in [
            (&registration_key_id, Some(&session_id)),
            (&stored_key_id, Some(&session_id)),
            (&imported_key_id, None),
        ] {
            let row_id = db
                .store_user_key(StoreUserKeyParams {
                    user_id: &user_id,
                    key_id,
                    enclave_id,
                    enclave_key_epoch: 1,
                    encrypted_private_key: &[1],
                    auth_pubkey: &[2],
                    origin_keygen_session_id: origin,
                })
                .await
                .unwrap();
            if key_id == &registration_key_id {
                let (session_id, user_id) = (session_id.clone(), user_id.clone());
                db.execute(move |connection, _| Box::pin(async move {
                    sqlx::query("INSERT INTO keygen_participants (keygen_session_id, user_id, user_key_id, registered_at) VALUES (?, ?, ?, 0)")
                        .bind(&session_id).bind(&user_id).bind(row_id)
                        .execute(connection).await?;
                    Ok(())
                })).await.unwrap();
            }
        }

        let restored = db.get_user_keys_for_enclave(enclave_id).await.unwrap();
        assert_eq!(restored.len(), 2);
        assert!(restored.iter().any(|key| key.key_id == stored_key_id));
        assert!(restored.iter().any(|key| key.key_id == imported_key_id));
        assert!(!restored.iter().any(|key| key.key_id == registration_key_id));
    }

    #[tokio::test]
    async fn reserved_key_ownership_is_immutable_and_import_rechecks_ownership_and_expiry() {
        let (db, _directory) = create_test_db().await;
        db.execute(|connection, _| Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(connection).await?;
            Ok(())
        })).await.unwrap();
        let user = UserId::new_v7();
        let key = KeyId::new_v7();
        let owner = [2; 33];
        let attacker = [3; 33];
        let expiry = DbUtils::current_timestamp() + 600;
        db.reserve_key_slot(&key, &user, EnclaveId::from(1), 1, expiry, &owner)
            .await
            .unwrap();
        assert!(matches!(
            db.reserve_key_slot(&key, &user, EnclaveId::from(1), 1, expiry, &attacker)
                .await,
            Err(ApiError::Conflict(_))
        ));
        assert!(db
            .move_reserved_to_pending_import(&key, &[7], &attacker, expiry)
            .await
            .is_err());
        let reserved = db.get_reserved_key_slot(&key).await.unwrap().unwrap();
        assert_eq!(reserved.auth_pubkey, owner);
        db.move_reserved_to_pending_import(&key, &[7], &owner, expiry)
            .await
            .unwrap();
        assert!(db
            .reserve_key_slot(&key, &user, EnclaveId::from(1), 1, expiry, &attacker)
            .await
            .is_err());
        assert!(db
            .move_reserved_to_pending_import(&key, &[8], &owner, expiry)
            .await
            .is_err());
        let expired = KeyId::new_v7();
        db.reserve_key_slot(&expired, &user, EnclaveId::from(1), 1, 0, &owner)
            .await
            .unwrap();
        assert!(db
            .move_reserved_to_pending_import(&expired, &[7], &owner, expiry)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn keygen_persistence_cannot_claim_an_existing_destination() {
        let (db, _directory) = create_test_db().await;
        db.execute(|connection, _| Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(connection).await?;
            Ok(())
        })).await.unwrap();
        let user = UserId::new_v7();
        let key = KeyId::new_v7();
        let expiry = DbUtils::current_timestamp() + 600;
        db.reserve_key_slot(&key, &user, EnclaveId::from(1), 1, expiry, &[2; 33])
            .await
            .unwrap();
        assert!(matches!(
            db.create_pending_key_store(
                &key,
                &user,
                &SessionId::new_v7(),
                EnclaveId::from(1),
                expiry,
                "proof"
            )
            .await,
            Err(ApiError::Conflict(_))
        ));
        assert!(db.get_pending_key_store(&key).await.unwrap().is_none());
    }

    const PARTICIPANT_AUTH: [u8; 33] = [2; 33];
    const IMPORT_AUTH: [u8; 33] = [3; 33];

    /// A completed keygen session whose participant may copy their key out of it.
    async fn keygen_participant(db: &Database) -> (UserId, SessionId) {
        let user_id = UserId::new_v7();
        let session_id = SessionId::new_v7();
        let seed_session_id = session_id.clone();
        db.execute(move |connection, _| Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(&mut *connection).await?;
            sqlx::query("INSERT INTO keygen_sessions (keygen_session_id, status_name, created_at, expires_at, expected_participants, status) VALUES (?, 'completed', 0, 1, '[]', '{}')")
                .bind(&seed_session_id).execute(&mut *connection).await?;
            Ok(())
        })).await.unwrap();
        let registration = db
            .store_user_key(StoreUserKeyParams {
                user_id: &user_id,
                key_id: &KeyId::new_v7(),
                enclave_id: EnclaveId::from(1),
                enclave_key_epoch: 1,
                encrypted_private_key: &[1],
                auth_pubkey: &PARTICIPANT_AUTH,
                origin_keygen_session_id: Some(&session_id),
            })
            .await
            .unwrap();
        let (seed_session_id, seed_user_id) = (session_id.clone(), user_id.clone());
        db.execute(move |connection, _| Box::pin(async move {
            sqlx::query("INSERT INTO keygen_participants (keygen_session_id, user_id, user_key_id, registered_at) VALUES (?, ?, ?, 0)")
                .bind(&seed_session_id).bind(&seed_user_id).bind(registration)
                .execute(connection).await?;
            Ok(())
        })).await.unwrap();
        (user_id, session_id)
    }

    /// Completing a keygen store or an import moves its row from a pending table
    /// into user_keys in one commit. A status poll must find it on one side.
    #[tokio::test]
    async fn key_status_reads_one_snapshot_across_a_completing_move() {
        let (db, _directory) = create_test_db().await;
        let (user_id, session_id) = keygen_participant(&db).await;
        let expiry = DbUtils::current_timestamp() + 600;
        let status = |key_id: &KeyId| {
            let (db, user_id, key_id) = (db.clone(), user_id.clone(), key_id.clone());
            async move {
                let operation = db
                    .get_key_operation_status(&user_id, &key_id)
                    .await
                    .unwrap()
                    .expect("key operation must stay readable");
                (
                    operation.status,
                    operation.error_message,
                    operation.auth_pubkey,
                )
            }
        };

        let stored = KeyId::new_v7();
        db.create_pending_key_store(
            &stored,
            &user_id,
            &session_id,
            EnclaveId::from(1),
            expiry,
            "proof",
        )
        .await
        .unwrap();
        assert_eq!(
            status(&stored).await,
            ("pending".to_string(), None, Some(PARTICIPANT_AUTH.to_vec()))
        );
        db.mark_pending_key_store_processing(&stored).await.unwrap();
        assert_eq!(status(&stored).await.0, "processing");

        // The poll that failed read user_keys before the completion committed
        // and the pending tables after it, so it found the key in neither.
        assert!(db
            .get_user_key_by_user_and_key(&user_id, &stored)
            .await
            .unwrap()
            .is_none());
        db.complete_pending_key_store(&stored, &[9], &PARTICIPANT_AUTH, 1)
            .await
            .unwrap();
        assert!(db.get_pending_key_import(&stored).await.unwrap().is_none());
        assert!(db.get_pending_key_store(&stored).await.unwrap().is_none());
        assert_eq!(
            status(&stored).await,
            (
                "completed".to_string(),
                None,
                Some(PARTICIPANT_AUTH.to_vec())
            )
        );
        assert!(db
            .get_key_operation_status(&UserId::new_v7(), &stored)
            .await
            .unwrap()
            .is_none());

        // A rejected import keeps its row, so the failure stays readable.
        let rejected = KeyId::new_v7();
        db.reserve_key_slot(
            &rejected,
            &user_id,
            EnclaveId::from(1),
            1,
            expiry,
            &IMPORT_AUTH,
        )
        .await
        .unwrap();
        db.move_reserved_to_pending_import(&rejected, &[7], &IMPORT_AUTH, expiry)
            .await
            .unwrap();
        db.mark_pending_key_import_processing(&rejected)
            .await
            .unwrap();
        db.fail_pending_key_import(&rejected, "rejected")
            .await
            .unwrap();
        assert_eq!(
            status(&rejected).await,
            (
                "failed".to_string(),
                Some("rejected".to_string()),
                Some(IMPORT_AUTH.to_vec())
            )
        );

        let imported = KeyId::new_v7();
        db.reserve_key_slot(
            &imported,
            &user_id,
            EnclaveId::from(1),
            1,
            expiry,
            &IMPORT_AUTH,
        )
        .await
        .unwrap();
        db.move_reserved_to_pending_import(&imported, &[7], &IMPORT_AUTH, expiry)
            .await
            .unwrap();
        assert_eq!(
            status(&imported).await,
            ("pending".to_string(), None, Some(IMPORT_AUTH.to_vec()))
        );
        db.complete_pending_key_import(&imported).await.unwrap();
        assert_eq!(
            status(&imported).await,
            ("completed".to_string(), None, Some(IMPORT_AUTH.to_vec()))
        );
    }

    /// Status polls that race the coordinator's completions never report a key
    /// operation missing. Separate reads per table missed it within a few moves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn key_status_polls_racing_completions_always_find_the_operation() {
        const MOVES: usize = 100;
        let directory = TempDir::new().unwrap();
        let db = Database::new(&DatabaseConfig {
            path: directory
                .path()
                .join("race.db")
                .to_string_lossy()
                .into_owned(),
            max_connections: 2,
            connection_timeout_secs: 5,
            idle_timeout_secs: Some(60),
            enable_wal_mode: Some(true),
        })
        .await
        .unwrap();
        let (user_id, session_id) = keygen_participant(&db).await;
        let expiry = DbUtils::current_timestamp() + 600;
        let current = Arc::new(std::sync::Mutex::new(None::<KeyId>));
        let done = Arc::new(AtomicBool::new(false));
        let poller = {
            let (db, user_id) = (db.clone(), user_id.clone());
            let (current, done) = (current.clone(), done.clone());
            tokio::spawn(async move {
                let mut polls = 0usize;
                while !done.load(Ordering::Acquire) {
                    let key_id = current.lock().unwrap().clone();
                    let Some(key_id) = key_id else {
                        tokio::task::yield_now().await;
                        continue;
                    };
                    let status = db.get_key_operation_status(&user_id, &key_id).await;
                    assert!(
                        status.unwrap().is_some(),
                        "status poll missed key operation {key_id}"
                    );
                    polls += 1;
                }
                polls
            })
        };

        for _ in 0..MOVES {
            let key_id = KeyId::new_v7();
            db.create_pending_key_store(
                &key_id,
                &user_id,
                &session_id,
                EnclaveId::from(1),
                expiry,
                "proof",
            )
            .await
            .unwrap();
            *current.lock().unwrap() = Some(key_id.clone());
            db.complete_pending_key_store(&key_id, &[9], &PARTICIPANT_AUTH, 1)
                .await
                .unwrap();
        }
        done.store(true, Ordering::Release);
        assert!(poller.await.unwrap() > 0);
    }

    /// SQLite 3.51.3 fixed the WAL-reset bug: two connections that write or checkpoint one WAL
    /// database at the same instant (the gateway and Litestream) could corrupt it.
    #[tokio::test]
    async fn bundled_sqlite_has_the_wal_reset_fix() {
        let (db, _directory) = create_test_db().await;
        let version: String = sqlx::query_scalar("SELECT sqlite_version()")
            .fetch_one(db.inner.readers())
            .await
            .unwrap();
        let parts: Vec<u32> = version
            .split('.')
            .map(|part| part.parse().unwrap())
            .collect();
        assert!(parts[..] >= [3, 51, 3][..], "bundled SQLite {version}");
    }

    /// Deployed databases record each applied migration's checksum, the SHA-384 of its file.
    /// A sqlx release that hashed migrations differently would refuse to open them.
    #[test]
    fn migration_checksums_are_the_sha384_of_each_file() {
        use sha2::{Digest, Sha384};
        let migrator = sqlx::migrate!("./migrations");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut checked = 0;
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if !name.ends_with(".sql") || name.ends_with(".down.sql") {
                continue;
            }
            let version: i64 = name.split('_').next().unwrap().parse().unwrap();
            let migration = migrator
                .iter()
                .find(|m| m.version == version && m.migration_type.is_up_migration())
                .unwrap_or_else(|| panic!("{name} is not embedded"));
            let text = std::fs::read(path).unwrap();
            assert_eq!(
                &migration.checksum[..],
                Sha384::digest(text).as_slice(),
                "{name}"
            );
            checked += 1;
        }
        assert!(checked > 0, "no migrations found");
        assert_eq!(
            checked,
            migrator.iter().count(),
            "every migration has a file"
        );
    }
}
