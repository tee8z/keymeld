//! Pure SQL store for keygen and signing sessions, participants, approvals, and stats.

use crate::{
    database::{
        models::{DatabaseStats, DbUtils, ProcessableSessionRecord},
        store::unix_timestamp_u64,
    },
    encrypted_data::{SigningEnclaveData, SigningSessionData},
    errors::ApiError,
    session::{
        keygen::{KeygenCollectingParticipants, KeygenReserved, KeygenSessionStatus},
        signing::{SigningCollectingParticipants, SigningSessionStatus},
        types::ParticipantData,
    },
};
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
use sqlx::{SqliteConnection, SqlitePool};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use tracing::{debug, warn};

#[derive(Clone, Default)]
pub(crate) struct SessionStore;

impl SessionStore {
    pub(crate) async fn get_stats(
        &self,
        pool: &SqlitePool,
        database_path: &str,
    ) -> Result<DatabaseStats, ApiError> {
        let keygen_session_count: i64 =
            sqlx::query_scalar!("SELECT COUNT(keygen_session_id) as count FROM keygen_sessions")
                .fetch_one(pool)
                .await?;

        let signing_session_count: i64 =
            sqlx::query_scalar!("SELECT COUNT(signing_session_id) as count FROM signing_sessions")
                .fetch_one(pool)
                .await?;

        let active_keygen_sessions: i64 = sqlx::query_scalar!(
            "SELECT COUNT(keygen_session_id) as count FROM keygen_sessions WHERE status_name NOT IN ('completed', 'failed')"
        )
        .fetch_one(pool)
        .await?;

        let active_signing_sessions: i64 = sqlx::query_scalar!(
            "SELECT COUNT(signing_session_id) as count FROM signing_sessions WHERE status_name NOT IN ('completed', 'failed')"
        )
        .fetch_one(pool)
        .await?;

        let total_participants: i64 =
            sqlx::query_scalar!("SELECT COUNT(id) as count FROM keygen_participants")
                .fetch_one(pool)
                .await?;

        let database_size = std::fs::metadata(database_path)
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

    pub(crate) async fn cleanup_expired_keygen(
        &self,
        connection: &mut SqliteConnection,
        now: OffsetDateTime,
    ) -> Result<usize, ApiError> {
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
    }

    pub(crate) async fn cleanup_old_completed_keygen(
        &self,
        connection: &mut SqliteConnection,
        retention_hours: u64,
        now: OffsetDateTime,
    ) -> Result<usize, ApiError> {
        let current_time = now.unix_timestamp();
        let retention_secs = i64::try_from(retention_hours)
            .unwrap_or(i64::MAX)
            .saturating_mul(3600);
        let cutoff_time = current_time.saturating_sub(retention_secs);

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
    }

    pub(crate) async fn cleanup_expired_signing(
        &self,
        connection: &mut SqliteConnection,
        now: OffsetDateTime,
    ) -> Result<usize, ApiError> {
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
    }

    pub(crate) async fn cleanup_old_completed_signing(
        &self,
        connection: &mut SqliteConnection,
        retention_hours: u64,
        now: OffsetDateTime,
    ) -> Result<usize, ApiError> {
        let current_time = now.unix_timestamp();
        let retention_secs = i64::try_from(retention_hours)
            .unwrap_or(i64::MAX)
            .saturating_mul(3600);
        let cutoff_time = current_time.saturating_sub(retention_secs);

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
    }

    pub(crate) async fn count_signing_for_keygen(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) as count FROM signing_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_one(pool)
        .await?;

        Ok(count as usize)
    }

    pub(crate) async fn get_keygen_max_signing_sessions(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<Option<u32>, ApiError> {
        let row = sqlx::query!(
            "SELECT max_signing_sessions FROM keygen_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_optional(pool)
        .await?;

        Ok(row.and_then(|r| r.max_signing_sessions.map(|s| s as u32)))
    }

    pub(crate) async fn reserve_keygen(
        &self,
        connection: &mut SqliteConnection,
        request: &ReserveKeygenSessionRequest,
        coordinator_enclave_id: EnclaveId,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let current_time_u64 = unix_timestamp_u64(now)?;
        let current_time = i64::try_from(current_time_u64)
            .map_err(|_| ApiError::Internal("System clock exceeds i64 timestamp".to_string()))?;
        let timeout_secs = i64::try_from(request.timeout_secs)
            .map_err(|_| ApiError::bad_request("Session timeout exceeds supported range"))?;
        let expires_at = current_time
            .checked_add(timeout_secs)
            .ok_or_else(|| ApiError::bad_request("Session expiry exceeds supported range"))?;
        let expires_at_u64 = u64::try_from(expires_at)
            .map_err(|_| ApiError::bad_request("Session expiry precedes Unix epoch"))?;

        let status = KeygenSessionStatus::Reserved(KeygenReserved {
            authorization_manifest: Box::new(request.authorization_manifest.clone()),
            keygen_session_id: request.keygen_session_id.clone(),
            coordinator_user_id: request.coordinator_user_id.clone(),
            coordinator_enclave_id,
            expected_participants: request.expected_participants.clone(),
            created_at: current_time_u64,
            expires_at: expires_at_u64,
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
        let expected_participants_json = serde_json::to_string(&request.expected_participants)?;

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
    }

    pub(crate) async fn initialize_keygen(
        &self,
        connection: &mut SqliteConnection,
        session_id: &SessionId,
        request: &InitializeKeygenSessionRequest,
        now: OffsetDateTime,
    ) -> Result<String, ApiError> {
        let existing_row = sqlx::query!(
            "SELECT status, coordinator_enclave_id FROM keygen_sessions WHERE keygen_session_id = $1",
            session_id
        )
        .fetch_optional(&mut *connection)
        .await?;

        let existing_row = existing_row
            .ok_or_else(|| ApiError::NotFound("Keygen session not found".to_string()))?;

        let status_json: String = existing_row.status;
        let existing_status: KeygenSessionStatus =
            serde_json::from_str(&status_json).map_err(|e| {
                ApiError::Internal(format!("Failed to deserialize session status: {e}"))
            })?;

        let reserved_session = match existing_status {
            KeygenSessionStatus::Reserved(reserved) => reserved,
            _ => {
                return Err(ApiError::BadRequest(
                    "Session is not in reserved state".to_string(),
                ))
            }
        };

        let current_time = now.unix_timestamp();
        if reserved_session.expires_at <= unix_timestamp_u64(now)? {
            return Err(ApiError::conflict("Keygen reservation has expired"));
        }
        request
            .verify_authorization(
                session_id,
                &reserved_session
                    .authorization_manifest
                    .manifest
                    .creator_pubkey,
            )
            .map_err(|e| {
                ApiError::unauthorized(format!("Invalid initialization authorization: {e}"))
            })?;
        if request.session_public_key
            != reserved_session
                .authorization_manifest
                .manifest
                .session_public_key
        {
            return Err(ApiError::bad_request(
                "Session public key does not match reservation",
            ));
        }
        request
            .recipient_authorization
            .verify(&reserved_session.authorization_manifest)
            .map_err(|e| ApiError::unauthorized(format!("Invalid enclave recipients: {e}")))?;

        let coordinator_pubkey = match PublicKey::from_slice(&request.coordinator_pubkey) {
            Ok(pubkey) => pubkey,
            Err(e) => {
                return Err(ApiError::bad_request(format!(
                    "Invalid coordinator public key: {e}"
                )))
            }
        };

        let new_status =
            KeygenSessionStatus::CollectingParticipants(KeygenCollectingParticipants {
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
    }

    pub(crate) async fn get_keygen_by_id(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<Option<KeygenSessionStatus>, ApiError> {
        let row = sqlx::query!(
            "SELECT status FROM keygen_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_optional(pool)
        .await?;

        match row {
            Some(row) => {
                let status_json: String = row.status;
                let mut status: KeygenSessionStatus =
                    serde_json::from_str(&status_json).map_err(|e| {
                        ApiError::Serialization(format!("Failed to deserialize keygen status: {e}"))
                    })?;

                let participants = self
                    .get_keygen_participants(pool, keygen_session_id)
                    .await?;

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

    pub(crate) async fn get_session_public_key(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let row = sqlx::query!(
            "SELECT session_public_key FROM keygen_sessions WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_optional(pool)
        .await?;

        match row {
            Some(row) => Ok(row.session_public_key),
            None => Ok(None),
        }
    }

    /// Claim one authorized slot and persist its key in the same transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn register_keygen_participant_with_encrypted_data(
        &self,
        connection: &mut SqliteConnection,
        keygen_session_id: &SessionId,
        request: &RegisterKeygenParticipantRequest,
        enclave_id: EnclaveId,
        enclave_key_epoch: u64,
        session_encrypted_data: &str,
        enclave_encrypted_data: &str,
        now: OffsetDateTime,
    ) -> Result<usize, ApiError> {
        let status_json: String =
            sqlx::query_scalar("SELECT status FROM keygen_sessions WHERE keygen_session_id = ?")
                .bind(keygen_session_id)
                .fetch_optional(&mut *connection)
                .await?
                .ok_or_else(|| ApiError::not_found("Keygen session not found"))?;
        let status: KeygenSessionStatus = serde_json::from_str(&status_json)?;
        let collecting = match status {
            KeygenSessionStatus::CollectingParticipants(s) => s,
            _ => {
                return Err(ApiError::conflict(
                    "Keygen session is not collecting participants",
                ))
            }
        };
        let current_time = now.unix_timestamp();
        if collecting.expires_at <= unix_timestamp_u64(now)? {
            return Err(ApiError::conflict("Keygen session has expired"));
        }
        if request.keygen_session_id != *keygen_session_id
            || !collecting.expected_participants.contains(&request.user_id)
        {
            return Err(ApiError::bad_request(
                "Participant is not expected in this session",
            ));
        }
        request
            .registration_authorization
            .verify(&collecting.authorization_manifest, enclave_encrypted_data)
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
            return Err(ApiError::bad_request(
                "Registration does not match its authorized context",
            ));
        }
        let registration_authorization =
            serde_json::to_string(&request.registration_authorization)?;
        let existing: Option<(String, Vec<u8>, Option<String>)> = sqlx::query_as(
            "SELECT kp.registration_authorization, uk.encrypted_private_key, kp.session_encrypted_data \
             FROM keygen_participants kp JOIN user_keys uk ON uk.id = kp.user_key_id \
             WHERE kp.keygen_session_id = ? AND kp.user_id = ?",
        )
        .bind(keygen_session_id)
        .bind(&request.user_id)
        .fetch_optional(&mut *connection)
        .await?;
        let encrypted_private_key = hex::decode(enclave_encrypted_data)
            .map_err(|e| ApiError::bad_request(format!("Invalid encrypted key: {e}")))?;
        if let Some((authorization, ciphertext, session_data)) = existing {
            if authorization != registration_authorization
                || ciphertext != encrypted_private_key
                || session_data.as_deref() != Some(session_encrypted_data)
            {
                return Err(ApiError::conflict("Participant slot is already claimed"));
            }
        } else {
            let key_id = KeyId::new_v7();
            let enclave_key_epoch_i64 = i64::try_from(enclave_key_epoch)
                .map_err(|_| ApiError::bad_request("Enclave key epoch exceeds supported range"))?;
            let user_key_id: i64 = sqlx::query_scalar(
                "INSERT INTO user_keys (user_id, key_id, enclave_id, enclave_key_epoch, \
                 encrypted_private_key, auth_pubkey, origin_keygen_session_id, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(&request.user_id)
            .bind(&key_id)
            .bind(i64::from(enclave_id))
            .bind(enclave_key_epoch_i64)
            .bind(&encrypted_private_key)
            .bind(&request.auth_pubkey)
            .bind(keygen_session_id)
            .bind(current_time)
            .bind(current_time)
            .fetch_one(&mut *connection)
            .await?;
            let inserted = sqlx::query(
                "INSERT INTO keygen_participants (keygen_session_id, user_id, user_key_id, \
                 registered_at, require_signing_approval, session_encrypted_data, registration_authorization) \
                 VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(keygen_session_id, user_id) DO NOTHING",
            )
            .bind(keygen_session_id)
            .bind(&request.user_id)
            .bind(user_key_id)
            .bind(current_time)
            .bind(request.require_signing_approval)
            .bind(session_encrypted_data)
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
        .bind(keygen_session_id)
        .fetch_one(&mut *connection)
        .await?;
        Ok(count as usize)
    }

    async fn get_keygen_participants(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<ParticipantData>, ApiError> {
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
        .fetch_all(pool)
        .await?;

        Ok(participants)
    }

    pub(crate) async fn get_keygen_participant(
        &self,
        pool: &SqlitePool,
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
        .fetch_optional(pool)
        .await?;

        Ok(participant)
    }

    pub(crate) async fn get_keygen_participant_count(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) as count FROM keygen_participants WHERE keygen_session_id = $1",
            keygen_session_id
        )
        .fetch_one(pool)
        .await?;

        Ok(count as usize)
    }

    pub(crate) async fn get_participant_auth_pubkey(
        &self,
        pool: &SqlitePool,
        user_id: &UserId,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<u8>, ApiError> {
        let auth_pubkey: Vec<u8> = sqlx::query_scalar!(
            r#"SELECT uk.auth_pubkey
             FROM keygen_participants kp
             JOIN user_keys uk ON kp.user_key_id = uk.id
             WHERE kp.user_id = $1 AND kp.keygen_session_id = $2"#,
            user_id,
            keygen_session_id
        )
        .fetch_one(pool)
        .await?;

        Ok(auth_pubkey)
    }

    pub(crate) async fn update_keygen_status(
        &self,
        connection: &mut SqliteConnection,
        keygen_session_id: &SessionId,
        status: &KeygenSessionStatus,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let status_json = serde_json::to_string(status).map_err(|e| {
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
    }

    pub(crate) async fn create_signing(
        &self,
        connection: &mut SqliteConnection,
        request: &CreateSigningSessionRequest,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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

        let manifest = keygen_status
            .authorization_manifest()
            .ok_or_else(|| ApiError::conflict("Session does not support signing authorization"))?;
        if request.signing_authorization.timeout_secs != request.timeout_secs {
            return Err(ApiError::bad_request(
                "Signing timeout differs from authorization",
            ));
        }
        request
            .signing_authorization
            .verify(
                &manifest.manifest.signing_pubkey,
                &request.keygen_session_id,
                &request.signing_session_id,
                &request.enclave_batch_items(),
            )
            .map_err(|e| ApiError::unauthorized(format!("Invalid signing authorization: {e}")))?;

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

        let current_time_u64 = unix_timestamp_u64(now)?;
        let current_time = i64::try_from(current_time_u64)
            .map_err(|_| ApiError::Internal("System clock exceeds i64 timestamp".to_string()))?;
        let timeout_secs = i64::try_from(request.timeout_secs)
            .map_err(|_| ApiError::bad_request("Session timeout exceeds supported range"))?;
        let expires_at = current_time
            .checked_add(timeout_secs)
            .ok_or_else(|| ApiError::bad_request("Session expiry exceeds supported range"))?;
        let expires_at_u64 = u64::try_from(expires_at)
            .map_err(|_| ApiError::bad_request("Session expiry precedes Unix epoch"))?;

        let participants_requiring_approval: Vec<UserId> = keygen_participants
            .iter()
            .filter(|p| p.require_signing_approval)
            .map(|p| p.user_id.clone())
            .collect();

        let registered_participants: BTreeMap<UserId, ParticipantData> = keygen_participants
            .iter()
            .map(|p| (p.user_id.clone(), p.clone()))
            .collect();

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
            created_at: current_time_u64,
            expires_at: expires_at_u64,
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

        let first_message_hash = request
            .batch_items
            .first()
            .map(|item| item.message_hash.clone())
            .unwrap_or_default();

        let session_data = SigningSessionData {
            message: Vec::new(),
            message_hash: first_message_hash.clone(),
            signed_message: None,
            adaptor_configs: Vec::new(),
            adaptor_signatures: None,
        };
        let session_encrypted = serde_json::to_string(&session_data).map_err(|e| {
            ApiError::Serialization(format!("Failed to serialize session data: {e}"))
        })?;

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
    }

    pub(crate) async fn get_signing_by_id(
        &self,
        pool: &SqlitePool,
        signing_session_id: &SessionId,
    ) -> Result<Option<SigningSessionStatus>, ApiError> {
        tracing::debug!("Loading signing session {}", signing_session_id);

        let row = sqlx::query!(
            "SELECT status FROM signing_sessions WHERE signing_session_id = $1",
            signing_session_id
        )
        .fetch_optional(pool)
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

                if let SigningSessionStatus::CollectingParticipants(ref mut collecting) = status {
                    tracing::debug!(
                        "Loading approval data for signing session {} (keygen: {})",
                        signing_session_id,
                        collecting.keygen_session_id
                    );

                    let participants_requiring_approval = self
                        .get_participants_requiring_approval(pool, &collecting.keygen_session_id)
                        .await
                        .map_err(|e| {
                            tracing::error!(
                                "Failed to get participants requiring approval for signing session {}: {}",
                                signing_session_id,
                                e
                            );
                            e
                        })?;

                    let proofs = self
                        .get_signing_session_approvals(pool, signing_session_id)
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

    pub(crate) async fn get_signing_participant_count(
        &self,
        pool: &SqlitePool,
        signing_session_id: &SessionId,
    ) -> Result<usize, ApiError> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) as count FROM signing_participants WHERE signing_session_id = $1",
            signing_session_id
        )
        .fetch_one(pool)
        .await?;

        Ok(count as usize)
    }

    pub(crate) async fn update_signing_status(
        &self,
        connection: &mut SqliteConnection,
        signing_session_id: &SessionId,
        status: &SigningSessionStatus,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let status_json = serde_json::to_string(status).map_err(|e| {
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
    }

    pub(crate) async fn get_keygen_id_from_signing(
        &self,
        pool: &SqlitePool,
        signing_session_id: &SessionId,
    ) -> Result<Option<SessionId>, ApiError> {
        let row: Option<SessionId> = sqlx::query_scalar!(
            r#"SELECT keygen_session_id as "keygen_session_id: SessionId" FROM signing_sessions WHERE signing_session_id = $1"#,
            signing_session_id
        )
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// Note: This function uses dynamic SQL building instead of `sqlx::query!` macros because
    /// SQLite does not support binding arrays to `IN` clauses.
    pub(crate) async fn get_processable_keygen_cursor(
        &self,
        pool: &SqlitePool,
        active_states: &[KeygenStatusKind],
        batch_size: u32,
        cursor: Option<&SessionId>,
        processing_timeout_mins: u64,
        max_retries: u16,
    ) -> Result<Vec<ProcessableSessionRecord>, ApiError> {
        let current_time = DbUtils::current_timestamp();
        let timeout_seconds = i64::try_from(processing_timeout_mins)
            .unwrap_or(i64::MAX)
            .saturating_mul(60);
        let batch_size_i32 = i32::try_from(batch_size).unwrap_or(i32::MAX);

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
            .bind(current_time)
            .bind(current_time)
            .bind(timeout_seconds)
            .bind(current_time)
            .bind(timeout_seconds)
            .bind(max_retries);

        if let Some(cursor) = cursor {
            query_builder = query_builder.bind(cursor);
        }

        query_builder = query_builder.bind(batch_size_i32);

        let records = query_builder.fetch_all(pool).await.map_err(|e| {
            ApiError::database(format!(
                "Failed to fetch processable keygen sessions with cursor: {e}"
            ))
        })?;

        Ok(records)
    }

    pub(crate) async fn get_processable_signing_cursor(
        &self,
        pool: &SqlitePool,
        active_states: &[SigningStatusKind],
        batch_size: u32,
        cursor: Option<&SessionId>,
        processing_timeout_mins: u64,
        max_retries: u16,
    ) -> Result<Vec<ProcessableSessionRecord>, ApiError> {
        let current_time = DbUtils::current_timestamp();
        let timeout_seconds = i64::try_from(processing_timeout_mins)
            .unwrap_or(i64::MAX)
            .saturating_mul(60);
        let batch_size_i32 = i32::try_from(batch_size).unwrap_or(i32::MAX);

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
            .bind(current_time)
            .bind(current_time)
            .bind(timeout_seconds)
            .bind(current_time)
            .bind(timeout_seconds)
            .bind(max_retries);

        if let Some(cursor) = cursor {
            query_builder = query_builder.bind(cursor);
        }

        query_builder = query_builder.bind(batch_size_i32);

        let records = query_builder.fetch_all(pool).await.map_err(|e| {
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

    pub(crate) async fn get_restorable_keygen_for_enclave(
        &self,
        pool: &SqlitePool,
        enclave_id: u32,
    ) -> Result<Vec<KeygenSessionStatus>, ApiError> {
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
        .fetch_all(pool)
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

            let participants = self.get_keygen_participants(pool, &session_id).await?;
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

    pub(crate) async fn record_keygen_restoration_failure(
        &self,
        connection: &mut SqliteConnection,
        session_id: &SessionId,
        max_attempts: i64,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let session_id_bytes = session_id.uuid().as_bytes().to_vec();
        let now = now.unix_timestamp();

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
    }

    pub(crate) async fn get_active_signing_for_enclave(
        &self,
        pool: &SqlitePool,
        enclave_id: u32,
    ) -> Result<Vec<SigningSessionStatus>, ApiError> {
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
        .fetch_all(pool)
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

    pub(crate) async fn reset_signing_to_collecting(
        &self,
        connection: &mut SqliteConnection,
        signing_session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
        let current_status: SigningSessionStatus =
            serde_json::from_str(&status_json).map_err(|e| {
                ApiError::Serialization(format!("Failed to deserialize signing status: {e}"))
            })?;

        let new_status = match current_status {
            SigningSessionStatus::CollectingParticipants(collecting) => {
                SigningSessionStatus::CollectingParticipants(SigningCollectingParticipants {
                    required_enclave_epochs: BTreeMap::new(),
                    ..collecting
                })
            }
            SigningSessionStatus::InitializingSession(init) => {
                let approved_participants: Vec<UserId> = sqlx::query_scalar!(
                    r#"SELECT user_id as "user_id: UserId" FROM signing_approvals WHERE signing_session_id = $1"#,
                    signing_session_id
                )
                .fetch_all(&mut *connection)
                .await?;

                let keygen_session_id = &init.keygen_session_id;
                let participants_requiring_approval: Vec<UserId> = sqlx::query_scalar!(
                    r#"SELECT user_id as "user_id: UserId" FROM keygen_participants
                             WHERE keygen_session_id = $1 AND require_signing_approval = true"#,
                    keygen_session_id
                )
                .fetch_all(&mut *connection)
                .await?;

                SigningSessionStatus::CollectingParticipants(SigningCollectingParticipants {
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
                })
            }
            SigningSessionStatus::DistributingNonces(_)
            | SigningSessionStatus::FinalizingSignature(_) => {
                return Err(ApiError::BadRequest(format!(
                    "Cannot reset signing session {} from state {}. Session data lost during state transition.",
                    signing_session_id,
                    current_status.kind()
                )));
            }
            SigningSessionStatus::Completed(_) | SigningSessionStatus::Failed(_) => {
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
    }

    pub(crate) async fn approve_signing(
        &self,
        connection: &mut SqliteConnection,
        signing_session_id: &SessionId,
        user_id: &UserId,
        approval: &ParticipantApproval,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let current_time = now.unix_timestamp();
        let current_time_u64 = unix_timestamp_u64(now)?;
        let status: String =
            sqlx::query_scalar("SELECT status FROM signing_sessions WHERE signing_session_id = ?")
                .bind(signing_session_id)
                .fetch_optional(&mut *connection)
                .await?
                .ok_or_else(|| ApiError::not_found("Signing session not found"))?;
        let session = match serde_json::from_str::<SigningSessionStatus>(&status)? {
            SigningSessionStatus::CollectingParticipants(s) => s,
            _ => {
                return Err(ApiError::conflict(
                    "Signing session is not accepting approvals",
                ))
            }
        };
        if session.expires_at <= current_time_u64 {
            return Err(ApiError::conflict("Signing session has expired"));
        }
        if approval.user_id != *user_id {
            return Err(ApiError::bad_request(
                "Approval participant does not match request path",
            ));
        }
        let participant = session
            .registered_participants
            .get(user_id)
            .ok_or_else(|| {
                ApiError::unauthorized("Participant does not belong to signing session")
            })?;
        approval
            .verify(
                &participant.auth_pubkey,
                &session.keygen_session_id,
                signing_session_id,
                &crate::session::signing::enclave_batch_items(&session.batch_items),
                current_time_u64,
            )
            .map_err(|e| ApiError::unauthorized(format!("Invalid batch approval: {e}")))?;
        let proof = serde_json::to_string(approval)?;
        sqlx::query(
            "INSERT INTO signing_approvals (signing_session_id, user_id, approved_at, \
             user_signature_validated, session_signature_validated, approval_proof) \
             VALUES (?, ?, ?, 1, 1, ?) ON CONFLICT(signing_session_id, user_id) DO UPDATE SET \
             approved_at = excluded.approved_at, approval_proof = excluded.approval_proof",
        )
        .bind(signing_session_id)
        .bind(user_id)
        .bind(current_time)
        .bind(&proof)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    async fn get_participants_requiring_approval(
        &self,
        pool: &SqlitePool,
        keygen_session_id: &SessionId,
    ) -> Result<Vec<UserId>, ApiError> {
        let user_ids: Vec<UserId> = sqlx::query_scalar!(
            r#"SELECT user_id as "user_id: UserId" FROM keygen_participants
             WHERE keygen_session_id = $1 AND require_signing_approval = true"#,
            keygen_session_id
        )
        .fetch_all(pool)
        .await?;

        Ok(user_ids)
    }

    async fn get_signing_session_approvals(
        &self,
        pool: &SqlitePool,
        signing_session_id: &SessionId,
    ) -> Result<Vec<ParticipantApproval>, ApiError> {
        let proofs: Vec<String> = sqlx::query_scalar(
            "SELECT approval_proof FROM signing_approvals WHERE signing_session_id = ?",
        )
        .bind(signing_session_id)
        .fetch_all(pool)
        .await?;
        proofs
            .into_iter()
            .map(|proof| serde_json::from_str(&proof).map_err(ApiError::from))
            .collect()
    }

    pub(crate) async fn list_keygen(
        &self,
        pool: &SqlitePool,
        limit: Option<usize>,
    ) -> Result<Vec<KeygenSessionStatus>, ApiError> {
        let limit_clause = limit.map(|l| format!(" LIMIT {}", l)).unwrap_or_default();

        let query = format!(
            "SELECT keygen_session_id, status FROM keygen_sessions ORDER BY created_at DESC{}",
            limit_clause
        );

        let rows = sqlx::query_as::<_, (SessionId, String)>(sqlx::AssertSqlSafe(query))
            .fetch_all(pool)
            .await?;

        let mut sessions = Vec::with_capacity(rows.len());
        for (session_id, status_json) in rows {
            let mut status: KeygenSessionStatus =
                serde_json::from_str(&status_json).map_err(|e| {
                    ApiError::Serialization(format!("Failed to deserialize keygen status: {e}"))
                })?;

            let participants = self.get_keygen_participants(pool, &session_id).await?;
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

    pub(crate) async fn list_signing(
        &self,
        pool: &SqlitePool,
        limit: Option<usize>,
    ) -> Result<Vec<SigningSessionStatus>, ApiError> {
        let limit_clause = limit.map(|l| format!(" LIMIT {}", l)).unwrap_or_default();

        let query = format!(
            "SELECT signing_session_id, status FROM signing_sessions ORDER BY created_at DESC{}",
            limit_clause
        );

        let rows = sqlx::query_as::<_, (SessionId, String)>(sqlx::AssertSqlSafe(query))
            .fetch_all(pool)
            .await?;

        let mut sessions = Vec::with_capacity(rows.len());
        for (_session_id, status_json) in rows {
            let status: SigningSessionStatus = serde_json::from_str(&status_json).map_err(|e| {
                ApiError::Serialization(format!("Failed to deserialize signing status: {e}"))
            })?;

            sessions.push(status);
        }

        Ok(sessions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        database::store::initialize_writer_connection,
        session::{keygen::KeygenCompleted, signing::SigningInitializingSession},
    };
    use keymeld_core::authorization::{
        EnclaveRecipientAuthorization, RegistrationAuthorization, RegistrationContext,
        SessionAuthorizationManifest, SignedSessionManifest, SigningAuthorization,
    };
    use keymeld_sdk::{SigningBatchItem, SigningMode};
    use secp256k1::{Secp256k1, SecretKey};
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    async fn setup_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        initialize_writer_connection(&mut conn).await.unwrap();
        sqlx::query(
            "INSERT INTO enclave_public_keys (enclave_id, public_key, cached_at, expires_at, is_healthy) VALUES (1, 'pk1', 0, 9999999999, 1), (2, 'pk2', 0, 9999999999, 1)",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        drop(conn);
        pool
    }

    fn keypair(seed: u8) -> ([u8; 32], Vec<u8>) {
        let secret = [seed; 32];
        let sk = SecretKey::from_byte_array(secret).unwrap();
        let pk = PublicKey::from_secret_key(&Secp256k1::new(), &sk)
            .serialize()
            .to_vec();
        (secret, pk)
    }

    struct SessionFixture {
        session_id: SessionId,
        u1: UserId,
        u2: UserId,
        signing_sk: [u8; 32],
        u1_slot_sk: [u8; 32],
        u2_slot_sk: [u8; 32],
        u1_auth_sk: [u8; 32],
        u1_auth_pk: Vec<u8>,
        u2_auth_pk: Vec<u8>,
        u1_pk: Vec<u8>,
        u2_pk: Vec<u8>,
        enclave_pk: Vec<u8>,
        reserve_req: ReserveKeygenSessionRequest,
        init_req: InitializeKeygenSessionRequest,
    }

    impl SessionFixture {
        fn new(timeout_secs: u64, max_signing_sessions: Option<u32>) -> Self {
            let session_id = SessionId::new_v7();
            let u1 = UserId::new_v7();
            let u2 = UserId::new_v7();
            let (creator_sk, creator_pk) = keypair(1);
            let (signing_sk, signing_pk) = keypair(2);
            let (_, session_pk) = keypair(3);
            let (u1_slot_sk, u1_slot_pk) = keypair(4);
            let (u2_slot_sk, u2_slot_pk) = keypair(5);
            let (_, enclave_pk) = keypair(6);
            let (_, coord_pk) = keypair(7);
            let (_, u1_pk) = keypair(8);
            let (_, u2_pk) = keypair(9);
            let (u1_auth_sk, u1_auth_pk) = keypair(10);
            let (_, u2_auth_pk) = keypair(11);

            let manifest = SessionAuthorizationManifest {
                keygen_session_id: session_id.clone(),
                coordinator_user_id: u1.clone(),
                creator_pubkey: creator_pk,
                signing_pubkey: signing_pk,
                session_public_key: session_pk.clone(),
                participant_verifiers: BTreeMap::from([
                    (u1.clone(), u1_slot_pk),
                    (u2.clone(), u2_slot_pk),
                ]),
                timeout_secs,
                max_signing_sessions,
                encrypted_taproot_tweak: "tweak".into(),
                subset_definitions: vec![],
                deposit_scope: None,
            };
            let signed_manifest = SignedSessionManifest::sign(manifest, &creator_sk).unwrap();
            let reserve_req = ReserveKeygenSessionRequest {
                authorization_manifest: signed_manifest.clone(),
                keygen_session_id: session_id.clone(),
                coordinator_user_id: u1.clone(),
                expected_participants: vec![u1.clone(), u2.clone()],
                timeout_secs,
                max_signing_sessions,
                encrypted_taproot_tweak: "tweak".into(),
                subset_definitions: vec![],
            };

            let recipient_auth = EnclaveRecipientAuthorization::sign(
                &signed_manifest,
                BTreeMap::from([
                    (u1.clone(), EnclaveId::new(1)),
                    (u2.clone(), EnclaveId::new(1)),
                ]),
                BTreeMap::from([(EnclaveId::new(1), enclave_pk.clone())]),
                &creator_sk,
            )
            .unwrap();
            let mut init_req = InitializeKeygenSessionRequest {
                recipient_authorization: recipient_auth,
                authorization_signature: Vec::new(),
                coordinator_pubkey: coord_pk,
                session_public_key: session_pk,
                encrypted_session_secret: "secret-abc".into(),
                encrypted_session_data: "session-data".into(),
                enclave_key_epoch: 1,
            };
            init_req
                .sign_authorization(&session_id, &creator_sk)
                .unwrap();

            Self {
                session_id,
                u1,
                u2,
                signing_sk,
                u1_slot_sk,
                u2_slot_sk,
                u1_auth_sk,
                u1_auth_pk,
                u2_auth_pk,
                u1_pk,
                u2_pk,
                enclave_pk,
                reserve_req,
                init_req,
            }
        }

        fn reg_request(
            &self,
            user: &UserId,
            slot_sk: &[u8; 32],
            pk: &[u8],
            auth_pk: &[u8],
            require_approval: bool,
            ciphertext: &str,
        ) -> RegisterKeygenParticipantRequest {
            let ctx = RegistrationContext {
                keygen_session_id: self.session_id.clone(),
                manifest_hash: self.reserve_req.authorization_manifest.digest().unwrap(),
                user_id: user.clone(),
                enclave_id: EnclaveId::new(1),
                enclave_key_epoch: 1,
                public_key: pk.to_vec(),
                auth_pubkey: auth_pk.to_vec(),
                require_signing_approval: require_approval,
            };
            let auth = RegistrationAuthorization::sign(slot_sk, ctx, ciphertext).unwrap();
            RegisterKeygenParticipantRequest {
                registration_authorization: auth,
                keygen_session_id: self.session_id.clone(),
                user_id: user.clone(),
                encrypted_private_key: ciphertext.to_string(),
                public_key: pk.to_vec(),
                encrypted_session_data: "sess-enc".into(),
                enclave_public_key: hex::encode(&self.enclave_pk),
                enclave_key_epoch: 1,
                require_signing_approval: require_approval,
                auth_pubkey: auth_pk.to_vec(),
            }
        }

        fn signing_request(
            &self,
            signing_id: SessionId,
            timeout_secs: u64,
        ) -> CreateSigningSessionRequest {
            let item = SigningBatchItem::new(
                vec![0x11; 32],
                "tweak".into(),
                SigningMode::Regular {
                    encrypted_message: "enc-msg".into(),
                },
            );
            let enclave_item = item.to_enclave_batch_item();
            let auth = SigningAuthorization::sign(
                &self.signing_sk,
                &self.session_id,
                &signing_id,
                timeout_secs,
                std::slice::from_ref(&enclave_item),
            )
            .unwrap();
            CreateSigningSessionRequest {
                signing_authorization: auth,
                signing_session_id: signing_id,
                keygen_session_id: self.session_id.clone(),
                timeout_secs,
                batch_items: vec![item],
            }
        }

        async fn create_completed_keygen(
            &self,
            store: &SessionStore,
            pool: &SqlitePool,
            now: OffsetDateTime,
            u1_requires_approval: bool,
        ) {
            let mut conn = pool.acquire().await.unwrap();
            store
                .reserve_keygen(&mut conn, &self.reserve_req, EnclaveId::new(1), now)
                .await
                .unwrap();
            let secret = store
                .initialize_keygen(&mut conn, &self.session_id, &self.init_req, now)
                .await
                .unwrap();
            assert_eq!(secret, "secret-abc");

            let reg1 = self.reg_request(
                &self.u1,
                &self.u1_slot_sk,
                &self.u1_pk,
                &self.u1_auth_pk,
                u1_requires_approval,
                "aabb",
            );
            let reg2 = self.reg_request(
                &self.u2,
                &self.u2_slot_sk,
                &self.u2_pk,
                &self.u2_auth_pk,
                false,
                "ccdd",
            );
            assert_eq!(
                store
                    .register_keygen_participant_with_encrypted_data(
                        &mut conn,
                        &self.session_id,
                        &reg1,
                        EnclaveId::new(1),
                        1,
                        "sess-1",
                        "aabb",
                        now,
                    )
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .register_keygen_participant_with_encrypted_data(
                        &mut conn,
                        &self.session_id,
                        &reg2,
                        EnclaveId::new(1),
                        1,
                        "sess-2",
                        "ccdd",
                        now,
                    )
                    .await
                    .unwrap(),
                2
            );
            drop(conn);

            let KeygenSessionStatus::CollectingParticipants(collecting) = store
                .get_keygen_by_id(pool, &self.session_id)
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("expected collecting keygen");
            };
            let completed = KeygenSessionStatus::Completed(
                KeygenCompleted::from_collecting_with_aggregate_key(
                    collecting,
                    "agg-pk".into(),
                    vec![],
                    vec![],
                    BTreeMap::new(),
                    "roster".into(),
                ),
            );
            let mut conn = pool.acquire().await.unwrap();
            store
                .update_keygen_status(&mut conn, &self.session_id, &completed, now)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn register_keygen_participant_enforces_every_context_and_idempotency_check() {
        let pool = setup_pool().await;
        let store = SessionStore;
        let now = OffsetDateTime::now_utc();
        let fx = SessionFixture::new(600, Some(7));

        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .reserve_keygen(&mut conn, &fx.reserve_req, EnclaveId::new(1), now)
                .await
                .unwrap();
            let secret = store
                .initialize_keygen(&mut conn, &fx.session_id, &fx.init_req, now)
                .await
                .unwrap();
            assert_eq!(secret, "secret-abc");
        }
        assert_eq!(
            store
                .get_keygen_max_signing_sessions(&pool, &fx.session_id)
                .await
                .unwrap(),
            Some(7)
        );

        let reg1 = fx.reg_request(
            &fx.u1,
            &fx.u1_slot_sk,
            &fx.u1_pk,
            &fx.u1_auth_pk,
            true,
            "aabb",
        );

        {
            let mut conn = pool.acquire().await.unwrap();
            // Expired session rejected (expires_at <= now)
            let expired_at =
                OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 600).unwrap();
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &reg1,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    expired_at,
                )
                .await
                .is_err());

            // Wrong request.keygen_session_id with expected user_id rejected
            let mut bad_sid = reg1.clone();
            bad_sid.keygen_session_id = SessionId::new_v7();
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &bad_sid,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // Unexpected user_id with matching keygen_session_id rejected
            let mut bad_user = reg1.clone();
            bad_user.user_id = UserId::new_v7();
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &bad_user,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // context.user_id != request.user_id (both expected, valid sig for u1, request says u2)
            let mut swapped_user = reg1.clone();
            swapped_user.user_id = fx.u2.clone();
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &swapped_user,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // context.enclave_id != enclave_id
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &reg1,
                    EnclaveId::new(2),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // context.enclave_key_epoch != enclave_key_epoch
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &reg1,
                    EnclaveId::new(1),
                    99,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // context.public_key != request.public_key
            let mut bad_pk = reg1.clone();
            bad_pk.public_key = vec![0xFF; 33];
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &bad_pk,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // context.auth_pubkey != request.auth_pubkey
            let mut bad_auth = reg1.clone();
            bad_auth.auth_pubkey = vec![0xEE; 33];
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &bad_auth,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // context.require_signing_approval != request.require_signing_approval
            let mut bad_approval = reg1.clone();
            bad_approval.require_signing_approval = !reg1.require_signing_approval;
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &bad_approval,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // Valid first registration succeeds and returns 1
            assert_eq!(
                store
                    .register_keygen_participant_with_encrypted_data(
                        &mut conn,
                        &fx.session_id,
                        &reg1,
                        EnclaveId::new(1),
                        1,
                        "sess-1",
                        "aabb",
                        now,
                    )
                    .await
                    .unwrap(),
                1
            );

            // Exact idempotent retry succeeds
            assert_eq!(
                store
                    .register_keygen_participant_with_encrypted_data(
                        &mut conn,
                        &fx.session_id,
                        &reg1,
                        EnclaveId::new(1),
                        1,
                        "sess-1",
                        "aabb",
                        now,
                    )
                    .await
                    .unwrap(),
                1
            );

            // Idempotency mismatch 1: different session_encrypted_data only
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &reg1,
                    EnclaveId::new(1),
                    1,
                    "different-sess",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // Idempotency mismatch 2: different stored ciphertext only
            sqlx::query("UPDATE user_keys SET encrypted_private_key = X'0000' WHERE user_id = ?")
                .bind(&fx.u1)
                .execute(&mut *conn)
                .await
                .unwrap();
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &reg1,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // Restore ciphertext, tamper stored registration_authorization only
            sqlx::query("UPDATE user_keys SET encrypted_private_key = X'AABB' WHERE user_id = ?")
                .bind(&fx.u1)
                .execute(&mut *conn)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE keygen_participants SET registration_authorization = 'tampered' WHERE user_id = ?",
            )
            .bind(&fx.u1)
            .execute(&mut *conn)
            .await
            .unwrap();
            assert!(store
                .register_keygen_participant_with_encrypted_data(
                    &mut conn,
                    &fx.session_id,
                    &reg1,
                    EnclaveId::new(1),
                    1,
                    "sess-1",
                    "aabb",
                    now,
                )
                .await
                .is_err());

            // Register second participant -> returns 2
            let reg2 = fx.reg_request(
                &fx.u2,
                &fx.u2_slot_sk,
                &fx.u2_pk,
                &fx.u2_auth_pk,
                false,
                "ccdd",
            );
            assert_eq!(
                store
                    .register_keygen_participant_with_encrypted_data(
                        &mut conn,
                        &fx.session_id,
                        &reg2,
                        EnclaveId::new(1),
                        1,
                        "sess-2",
                        "ccdd",
                        now,
                    )
                    .await
                    .unwrap(),
                2
            );
        }

        assert_eq!(
            store
                .get_keygen_participant_count(&pool, &fx.session_id)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .get_participant_auth_pubkey(&pool, &fx.u1, &fx.session_id)
                .await
                .unwrap(),
            fx.u1_auth_pk
        );
    }

    #[tokio::test]
    async fn signing_approvals_cursors_restoration_stats_and_listing() {
        let pool = setup_pool().await;
        let store = SessionStore;
        let now = OffsetDateTime::now_utc();
        let now_u64 = now.unix_timestamp() as u64;

        // 1 completed keygen (with u1 requiring approval) + 2 active keygens for stats arithmetic
        let fx_completed = SessionFixture::new(600, Some(5));
        fx_completed
            .create_completed_keygen(&store, &pool, now, true)
            .await;

        let fx_active1 = SessionFixture::new(600, None);
        let fx_active2 = SessionFixture::new(600, None);
        {
            let mut conn = pool.acquire().await.unwrap();
            for fx in [&fx_active1, &fx_active2] {
                store
                    .reserve_keygen(&mut conn, &fx.reserve_req, EnclaveId::new(1), now)
                    .await
                    .unwrap();
                store
                    .initialize_keygen(&mut conn, &fx.session_id, &fx.init_req, now)
                    .await
                    .unwrap();
            }
        }

        // Create signing session: mismatched timeout_secs rejected first
        let s1 = SessionId::new_v7();
        let mut bad_timeout = fx_completed.signing_request(s1.clone(), 600);
        bad_timeout.timeout_secs = 601;
        {
            let mut conn = pool.acquire().await.unwrap();
            assert!(store
                .create_signing(&mut conn, &bad_timeout, now)
                .await
                .is_err());

            let good_s1 = fx_completed.signing_request(s1.clone(), 600);
            store
                .create_signing(&mut conn, &good_s1, now)
                .await
                .unwrap();

            let s2 = SessionId::new_v7();
            let good_s2 = fx_completed.signing_request(s2, 600);
            store
                .create_signing(&mut conn, &good_s2, now)
                .await
                .unwrap();
        }

        // Stats: 3 keygen (2 active) + 2 signing (2 active) -> total=5, active=4 (kills + -> *, -)
        // Add a third active keygen so active_keygen=3, active_signing=2 -> 3+2=5 vs 3*2=6, 3-2=1!
        let fx_active3 = SessionFixture::new(600, None);
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .reserve_keygen(&mut conn, &fx_active3.reserve_req, EnclaveId::new(1), now)
                .await
                .unwrap();
            store
                .initialize_keygen(&mut conn, &fx_active3.session_id, &fx_active3.init_req, now)
                .await
                .unwrap();
        }
        let stats = store.get_stats(&pool, ":memory:").await.unwrap();
        assert_eq!(stats.total_keygen_sessions, 4);
        assert_eq!(stats.total_signing_sessions, 2);
        assert_eq!(stats.total_sessions, 6);
        assert_eq!(stats.active_keygen_sessions, 3);
        assert_eq!(stats.active_signing_sessions, 2);
        assert_eq!(stats.active_sessions, 5);

        assert_eq!(
            store
                .count_signing_for_keygen(&pool, &fx_completed.session_id)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .get_signing_participant_count(&pool, &s1)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            store.get_keygen_id_from_signing(&pool, &s1).await.unwrap(),
            Some(fx_completed.session_id.clone())
        );

        // Approvals: get_participants_requiring_approval, approve_signing, get_signing_session_approvals
        let req_approval = store
            .get_participants_requiring_approval(&pool, &fx_completed.session_id)
            .await
            .unwrap();
        assert_eq!(req_approval, vec![fx_completed.u1.clone()]);

        let SigningSessionStatus::CollectingParticipants(collecting_s1) =
            store.get_signing_by_id(&pool, &s1).await.unwrap().unwrap()
        else {
            panic!("expected collecting signing session");
        };
        let batch = crate::session::signing::enclave_batch_items(&collecting_s1.batch_items);
        let approval = ParticipantApproval::sign(
            &fx_completed.u1_auth_sk,
            fx_completed.u1.clone(),
            &fx_completed.session_id,
            &s1,
            now_u64,
            &batch,
        )
        .unwrap();

        {
            let mut conn = pool.acquire().await.unwrap();
            // Expired timestamp rejected (expires_at <= now)
            let expired_now =
                OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 600).unwrap();
            assert!(store
                .approve_signing(&mut conn, &s1, &fx_completed.u1, &approval, expired_now)
                .await
                .is_err());
            // Mismatched path user_id rejected
            assert!(store
                .approve_signing(&mut conn, &s1, &fx_completed.u2, &approval, now)
                .await
                .is_err());
            // Valid approval succeeds
            store
                .approve_signing(&mut conn, &s1, &fx_completed.u1, &approval, now)
                .await
                .unwrap();
        }
        let approvals = store
            .get_signing_session_approvals(&pool, &s1)
            .await
            .unwrap();
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].user_id, fx_completed.u1);

        let reloaded = store.get_signing_by_id(&pool, &s1).await.unwrap().unwrap();
        let SigningSessionStatus::CollectingParticipants(reloaded_collecting) = reloaded else {
            panic!("expected collecting");
        };
        assert_eq!(
            reloaded_collecting.approved_participants,
            vec![fx_completed.u1.clone()]
        );

        // Cursors, lists, active signing for enclave, update_signing_status, reset_signing_to_collecting
        assert!(!store
            .get_processable_keygen_cursor(
                &pool,
                &[KeygenStatusKind::CollectingParticipants],
                10,
                None,
                5,
                3,
            )
            .await
            .unwrap()
            .is_empty());
        assert!(!store
            .get_processable_signing_cursor(
                &pool,
                &[SigningStatusKind::CollectingParticipants],
                10,
                None,
                5,
                3,
            )
            .await
            .unwrap()
            .is_empty());
        assert!(!store.list_keygen(&pool, Some(10)).await.unwrap().is_empty());
        assert!(!store
            .list_signing(&pool, Some(10))
            .await
            .unwrap()
            .is_empty());
        assert!(!store
            .get_active_signing_for_enclave(&pool, 1)
            .await
            .unwrap()
            .is_empty());

        let init_status = SigningSessionStatus::InitializingSession(
            SigningInitializingSession::from(reloaded_collecting),
        );
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .update_signing_status(&mut conn, &s1, &init_status, now)
                .await
                .unwrap();
        }
        assert!(matches!(
            store.get_signing_by_id(&pool, &s1).await.unwrap().unwrap(),
            SigningSessionStatus::InitializingSession(_)
        ));
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .reset_signing_to_collecting(&mut conn, &s1, now)
                .await
                .unwrap();
        }
        assert!(matches!(
            store.get_signing_by_id(&pool, &s1).await.unwrap().unwrap(),
            SigningSessionStatus::CollectingParticipants(_)
        ));

        // Restoration query and failure recording
        assert_eq!(
            store
                .get_restorable_keygen_for_enclave(&pool, 1)
                .await
                .unwrap()
                .len(),
            1
        );
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .record_keygen_restoration_failure(&mut conn, &fx_completed.session_id, 1, now)
                .await
                .unwrap();
        }
        assert!(store
            .get_restorable_keygen_for_enclave(&pool, 1)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn cleanup_methods_return_exact_counts_and_log_only_when_rows_deleted() {
        struct ModuleDebugCounter {
            target: &'static str,
            count: Arc<AtomicUsize>,
        }
        impl tracing::Subscriber for ModuleDebugCounter {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::DEBUG
                    && event.metadata().target() == self.target
                {
                    self.count.fetch_add(1, Ordering::SeqCst);
                }
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let pool = setup_pool().await;
        let store = SessionStore;
        let now = OffsetDateTime::now_utc();
        let debug_count = Arc::new(AtomicUsize::new(0));
        let _guard = tracing::subscriber::set_default(ModuleDebugCounter {
            target: module_path!().trim_end_matches("::tests"),
            count: debug_count.clone(),
        });

        // 0-row cleanups return 0 and emit 0 debug logs
        {
            let mut conn = pool.acquire().await.unwrap();
            debug_count.store(0, Ordering::SeqCst);
            assert_eq!(
                store.cleanup_expired_keygen(&mut conn, now).await.unwrap(),
                0
            );
            assert_eq!(
                store
                    .cleanup_old_completed_keygen(&mut conn, 1, now)
                    .await
                    .unwrap(),
                0
            );
            assert_eq!(
                store.cleanup_expired_signing(&mut conn, now).await.unwrap(),
                0
            );
            assert_eq!(
                store
                    .cleanup_old_completed_signing(&mut conn, 1, now)
                    .await
                    .unwrap(),
                0
            );
        }
        assert_eq!(debug_count.load(Ordering::SeqCst), 0);

        // Create 2 expired keygen sessions (timeout=60s, clean at now + 120s)
        let exp_kg1 = SessionFixture::new(60, None);
        let exp_kg2 = SessionFixture::new(60, None);
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .reserve_keygen(&mut conn, &exp_kg1.reserve_req, EnclaveId::new(1), now)
                .await
                .unwrap();
            store
                .reserve_keygen(&mut conn, &exp_kg2.reserve_req, EnclaveId::new(1), now)
                .await
                .unwrap();
            let future_now =
                OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 120).unwrap();
            debug_count.store(0, Ordering::SeqCst);
            assert_eq!(
                store
                    .cleanup_expired_keygen(&mut conn, future_now)
                    .await
                    .unwrap(),
                2
            );
        }
        assert_eq!(debug_count.swap(0, Ordering::SeqCst), 1);

        // Create 2 completed keygen sessions and clean old completed after 2 hours (retention=1h)
        let old_kg1 = SessionFixture::new(7200, None);
        let old_kg2 = SessionFixture::new(7200, None);
        old_kg1
            .create_completed_keygen(&store, &pool, now, false)
            .await;
        old_kg2
            .create_completed_keygen(&store, &pool, now, false)
            .await;

        // Also create 2 expired signing sessions + 2 completed signing sessions under old_kg1
        let exp_s1 = SessionId::new_v7();
        let exp_s2 = SessionId::new_v7();
        let old_s1 = SessionId::new_v7();
        let old_s2 = SessionId::new_v7();
        {
            let mut conn = pool.acquire().await.unwrap();
            for sid in [&exp_s1, &exp_s2] {
                let req = old_kg1.signing_request(sid.clone(), 60);
                store.create_signing(&mut conn, &req, now).await.unwrap();
            }
            for sid in [&old_s1, &old_s2] {
                let req = old_kg1.signing_request(sid.clone(), 7200);
                store.create_signing(&mut conn, &req, now).await.unwrap();
                sqlx::query(
                    "UPDATE signing_sessions SET status_name = 'completed', completed_at = ? WHERE signing_session_id = ?",
                )
                .bind(now.unix_timestamp())
                .bind(sid)
                .execute(&mut *conn)
                .await
                .unwrap();
            }

            let plus_120s =
                OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 120).unwrap();
            debug_count.store(0, Ordering::SeqCst);
            assert_eq!(
                store
                    .cleanup_expired_signing(&mut conn, plus_120s)
                    .await
                    .unwrap(),
                2
            );
            assert_eq!(debug_count.swap(0, Ordering::SeqCst), 1);

            let plus_2h = OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 7200).unwrap();
            debug_count.store(0, Ordering::SeqCst);
            assert_eq!(
                store
                    .cleanup_old_completed_signing(&mut conn, 1, plus_2h)
                    .await
                    .unwrap(),
                2
            );
            assert_eq!(debug_count.swap(0, Ordering::SeqCst), 1);

            debug_count.store(0, Ordering::SeqCst);
            assert_eq!(
                store
                    .cleanup_old_completed_keygen(&mut conn, 1, plus_2h)
                    .await
                    .unwrap(),
                2
            );
            assert_eq!(debug_count.swap(0, Ordering::SeqCst), 1);
        }
    }
}
