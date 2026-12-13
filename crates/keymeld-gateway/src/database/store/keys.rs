//! Pure SQL store for user keys, reserved key slots, single-signer sessions,
//! and pending key import/store operations.

use crate::{
    database::models::{
        CreatePendingKeyImportOwned, CreatePendingKeyStoreOwned, CreateSingleSigningOwned, DbUtils,
        KeyOperationStatus, PendingKeyImport, PendingKeyStore, ReserveKeySlotOwned,
        ReservedKeySlot, SingleSigningSession, StoreUserKeyOwned, UserKey,
    },
    errors::ApiError,
};
use keymeld_core::identifiers::{EnclaveId, KeyId, SessionId, UserId};
use sqlx::{SqliteConnection, SqlitePool};
use time::OffsetDateTime;

#[derive(Clone, Default)]
pub(crate) struct UserKeyStore;

impl UserKeyStore {
    /// Reserve a key slot for the two-phase import flow
    pub(crate) async fn reserve_key_slot(
        &self,
        connection: &mut SqliteConnection,
        params: &ReserveKeySlotOwned,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let now = now.unix_timestamp();
        let enclave_key_epoch_i64 = i64::try_from(params.enclave_key_epoch)
            .map_err(|_| ApiError::bad_request("Enclave key epoch exceeds supported range"))?;
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_keys WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_imports WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_stores WHERE key_id = ?)")
            .bind(&params.key_id)
            .bind(&params.key_id)
            .bind(&params.key_id)
            .fetch_one(&mut *connection)
            .await?;
        if exists {
            return Err(ApiError::conflict("Key ID is already claimed"));
        }
        let inserted = sqlx::query(
            r#"INSERT INTO reserved_key_slots (
                        key_id, user_id, enclave_id, enclave_key_epoch, reserved_at, expires_at, auth_pubkey
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING"#,
        )
        .bind(&params.key_id)
        .bind(&params.user_id)
        .bind(params.enclave_id)
        .bind(enclave_key_epoch_i64)
        .bind(now)
        .bind(params.expires_at)
        .bind(&params.auth_pubkey)
        .execute(&mut *connection)
        .await?;
        if inserted.rows_affected() != 1 {
            return Err(ApiError::conflict("Key ID is already reserved"));
        }
        Ok(())
    }

    /// Get a reserved key slot
    pub(crate) async fn get_reserved_key_slot(
        &self,
        pool: &SqlitePool,
        key_id: &KeyId,
    ) -> Result<Option<ReservedKeySlot>, ApiError> {
        let row = sqlx::query_as::<_, ReservedKeySlot>(
            r#"SELECT key_id, user_id, enclave_id, enclave_key_epoch, reserved_at, expires_at, auth_pubkey
             FROM reserved_key_slots
             WHERE key_id = ? AND expires_at > ?"#,
        )
        .bind(key_id)
        .bind(DbUtils::current_timestamp())
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// Delete a reserved key slot (after successful import or expiry cleanup)
    pub(crate) async fn delete_reserved_key_slot(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
    ) -> Result<(), ApiError> {
        sqlx::query!(
            r#"DELETE FROM reserved_key_slots WHERE key_id = $1"#,
            key_id
        )
        .execute(&mut *connection)
        .await?;

        Ok(())
    }

    /// Store a user key
    pub(crate) async fn store_user_key(
        &self,
        connection: &mut SqliteConnection,
        params: &StoreUserKeyOwned,
        now: OffsetDateTime,
    ) -> Result<i64, ApiError> {
        let user_id = &params.user_id;
        let key_id = &params.key_id;
        let enclave_id = params.enclave_id;
        let enclave_key_epoch_i64 = i64::try_from(params.enclave_key_epoch)
            .map_err(|_| ApiError::bad_request("Enclave key epoch exceeds supported range"))?;
        let encrypted_private_key = params.encrypted_private_key.as_slice();
        let auth_pubkey = params.auth_pubkey.as_slice();
        let origin_keygen_session_id = &params.origin_keygen_session_id;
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
    }

    /// Get a user key by key_id
    pub(crate) async fn get_user_key(
        &self,
        pool: &SqlitePool,
        key_id: &KeyId,
    ) -> Result<Option<UserKey>, ApiError> {
        let row = sqlx::query_as::<_, UserKey>(
            r#"SELECT id, user_id, key_id, enclave_id, enclave_key_epoch,
                    encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                    created_at, updated_at
             FROM user_keys
             WHERE key_id = ?"#,
        )
        .bind(key_id)
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// Get a user key by user_id and key_id
    pub(crate) async fn get_user_key_by_user_and_key(
        &self,
        pool: &SqlitePool,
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
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// List all keys for a user
    pub(crate) async fn list_user_keys(
        &self,
        pool: &SqlitePool,
        user_id: &UserId,
    ) -> Result<Vec<UserKey>, ApiError> {
        let rows = sqlx::query_as::<_, UserKey>(
            r#"SELECT id, user_id, key_id, enclave_id, enclave_key_epoch,
                    encrypted_private_key, auth_pubkey, origin_keygen_session_id,
                    created_at, updated_at
             FROM user_keys
             WHERE user_id = ?
             ORDER BY created_at DESC"#,
        )
        .bind(user_id)
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// Delete a user key and its associated signing sessions atomically
    pub(crate) async fn delete_user_key(
        &self,
        connection: &mut SqliteConnection,
        user_id: &UserId,
        key_id: &KeyId,
    ) -> Result<bool, ApiError> {
        // First get the user_key id to delete associated signing sessions
        let user_key_row: Option<(i64,)> =
            sqlx::query_as(r#"SELECT id FROM user_keys WHERE user_id = $1 AND key_id = $2"#)
                .bind(user_id)
                .bind(key_id)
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
    }

    /// Get stored single-signer keys for restoration. Registration envelopes are
    /// restored through the keygen protocol, which verifies their slot proofs.
    pub(crate) async fn get_user_keys_for_enclave(
        &self,
        pool: &SqlitePool,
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
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// Create a single signing session
    pub(crate) async fn create_single_signing_session(
        &self,
        connection: &mut SqliteConnection,
        params: &CreateSingleSigningOwned,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let signing_session_id = &params.signing_session_id;
        let user_key_id = params.user_key_id;
        let encrypted_message = params.encrypted_message.as_slice();
        let encrypted_session_secret = params.encrypted_session_secret.as_slice();
        let signature_type = params.signature_type.as_str();
        let approval_signature = params.approval_signature.as_slice();
        let approval_timestamp = params.approval_timestamp;
        let expires_at = params.expires_at;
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
    }

    /// Get a single signing session
    pub(crate) async fn get_single_signing_session(
        &self,
        pool: &SqlitePool,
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
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// Update single signing session with result
    pub(crate) async fn update_single_signing_result(
        &self,
        connection: &mut SqliteConnection,
        signing_session_id: &SessionId,
        encrypted_signature: Option<&str>,
        error_message: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let status = if encrypted_signature.is_some() {
            "completed"
        } else {
            "failed"
        };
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
    }

    /// Get processable single signing sessions
    pub(crate) async fn get_processable_single_signing_sessions(
        &self,
        pool: &SqlitePool,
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
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// Mark single signing session as processing
    pub(crate) async fn mark_single_signing_processing(
        &self,
        connection: &mut SqliteConnection,
        signing_session_id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
    }

    /// Atomically move a reserved key slot to pending key import
    pub(crate) async fn move_reserved_to_pending_import(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        encrypted_private_key: &[u8],
        auth_pubkey: &[u8],
        expires_at: i64,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
        .bind(key_id)
        .bind(encrypted_private_key)
        .bind(auth_pubkey)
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
            .bind(key_id)
            .execute(&mut *connection)
            .await?;

        Ok(())
    }

    /// Create a pending key import record
    pub(crate) async fn create_pending_key_import(
        &self,
        connection: &mut SqliteConnection,
        params: &CreatePendingKeyImportOwned,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let key_id = &params.key_id;
        let user_id = &params.user_id;
        let enclave_id = params.enclave_id;
        let enclave_key_epoch_i64 = i64::try_from(params.enclave_key_epoch)
            .map_err(|_| ApiError::bad_request("Enclave key epoch exceeds supported range"))?;
        let encrypted_private_key = params.encrypted_private_key.as_slice();
        let auth_pubkey = params.auth_pubkey.as_slice();
        let expires_at = params.expires_at;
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
    }

    /// Get a pending key import by key_id
    pub(crate) async fn get_pending_key_import(
        &self,
        pool: &SqlitePool,
        key_id: &KeyId,
    ) -> Result<Option<PendingKeyImport>, ApiError> {
        let row = sqlx::query_as::<_, PendingKeyImport>(
            r#"SELECT * FROM pending_key_imports WHERE key_id = ?"#,
        )
        .bind(key_id)
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// Get processable pending key imports (for coordinator)
    pub(crate) async fn get_processable_pending_key_imports(
        &self,
        pool: &SqlitePool,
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
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// Mark pending key import as processing
    pub(crate) async fn mark_pending_key_import_processing(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
    }

    /// Complete pending key import - atomically move to user_keys table
    pub(crate) async fn complete_pending_key_import(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
        .bind(key_id)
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
            .bind(key_id)
            .execute(&mut *connection)
            .await?;

        Ok(())
    }

    /// Fail pending key import with error message
    pub(crate) async fn fail_pending_key_import(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        error_message: &str,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
    }

    /// Create a pending key store record
    pub(crate) async fn create_pending_key_store(
        &self,
        connection: &mut SqliteConnection,
        params: &CreatePendingKeyStoreOwned,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let now = now.unix_timestamp();
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_keys WHERE key_id = ? UNION ALL SELECT 1 FROM reserved_key_slots WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_imports WHERE key_id = ? UNION ALL SELECT 1 FROM pending_key_stores WHERE key_id = ?)")
            .bind(&params.key_id)
            .bind(&params.key_id)
            .bind(&params.key_id)
            .bind(&params.key_id)
            .fetch_one(&mut *connection)
            .await?;
        if exists {
            return Err(ApiError::conflict("Destination key ID is already claimed"));
        }
        sqlx::query(
            r#"INSERT INTO pending_key_stores (
                        key_id, user_id, keygen_session_id, enclave_id, status_name,
                        created_at, updated_at, expires_at, authorization
                    ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?)"#,
        )
        .bind(&params.key_id)
        .bind(&params.user_id)
        .bind(&params.keygen_session_id)
        .bind(params.enclave_id)
        .bind(now)
        .bind(now)
        .bind(params.expires_at)
        .bind(&params.authorization)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    /// Get a pending key store by key_id
    pub(crate) async fn get_pending_key_store(
        &self,
        pool: &SqlitePool,
        key_id: &KeyId,
    ) -> Result<Option<PendingKeyStore>, ApiError> {
        let row = sqlx::query_as::<_, PendingKeyStore>(
            r#"SELECT * FROM pending_key_stores WHERE key_id = ?"#,
        )
        .bind(key_id)
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    /// Get processable pending key stores (for coordinator)
    pub(crate) async fn get_processable_pending_key_stores(
        &self,
        pool: &SqlitePool,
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
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    /// Mark pending key store as processing
    pub(crate) async fn mark_pending_key_store_processing(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
    }

    /// Complete pending key store - atomically store encrypted key from enclave response
    pub(crate) async fn complete_pending_key_store(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        encrypted_private_key: &[u8],
        auth_pubkey: &[u8],
        enclave_key_epoch: u64,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let now = now.unix_timestamp();
        let enclave_key_epoch_i64 = i64::try_from(enclave_key_epoch)
            .map_err(|_| ApiError::bad_request("Enclave key epoch exceeds supported range"))?;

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
        .bind(key_id)
        .bind(enclave_key_epoch_i64)
        .bind(encrypted_private_key)
        .bind(auth_pubkey)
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
            .bind(key_id)
            .execute(&mut *connection)
            .await?;

        Ok(())
    }

    /// Fail pending key store with error message
    pub(crate) async fn fail_pending_key_store(
        &self,
        connection: &mut SqliteConnection,
        key_id: &KeyId,
        error_message: &str,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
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
    }

    /// Get key operation status (checks both pending tables and user_keys)
    ///
    /// Completing an import or keygen store moves its row from a pending table
    /// into user_keys in one transaction. Separate reads per table can straddle
    /// that commit and find the row in neither, so one statement reads all three
    /// tables from a single snapshot.
    pub(crate) async fn get_key_operation_status(
        &self,
        pool: &SqlitePool,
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
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::store::initialize_writer_connection;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn setup_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        initialize_writer_connection(&mut conn).await.unwrap();
        sqlx::query(
            "INSERT INTO enclave_public_keys (enclave_id, public_key, cached_at, expires_at, is_healthy) VALUES (1, 'pk1', 0, 9999999999, 1)",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        drop(conn);
        pool
    }

    #[tokio::test]
    async fn reserved_slot_and_user_key_crud_lifecycle() {
        let pool = setup_pool().await;
        let store = UserKeyStore;
        let now = OffsetDateTime::now_utc();
        let future = now.unix_timestamp() + 600;
        let user_id = UserId::new_v7();
        let slot_key = KeyId::new_v7();
        let key1 = KeyId::new_v7();
        let key2 = KeyId::new_v7();

        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .reserve_key_slot(
                    &mut conn,
                    &ReserveKeySlotOwned {
                        key_id: slot_key.clone(),
                        user_id: user_id.clone(),
                        enclave_id: EnclaveId::new(1),
                        enclave_key_epoch: 1,
                        expires_at: future,
                        auth_pubkey: vec![2; 33],
                    },
                    now,
                )
                .await
                .unwrap();
        }
        assert!(store
            .get_reserved_key_slot(&pool, &slot_key)
            .await
            .unwrap()
            .is_some());

        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .delete_reserved_key_slot(&mut conn, &slot_key)
                .await
                .unwrap();
        }
        assert!(store
            .get_reserved_key_slot(&pool, &slot_key)
            .await
            .unwrap()
            .is_none());

        {
            let mut conn = pool.acquire().await.unwrap();
            for kid in [&key1, &key2] {
                store
                    .store_user_key(
                        &mut conn,
                        &StoreUserKeyOwned {
                            user_id: user_id.clone(),
                            key_id: kid.clone(),
                            enclave_id: EnclaveId::new(1),
                            enclave_key_epoch: 1,
                            encrypted_private_key: vec![0xAA; 32],
                            auth_pubkey: vec![0x02; 33],
                            origin_keygen_session_id: None,
                        },
                        now,
                    )
                    .await
                    .unwrap();
            }
        }

        let by_key = store.get_user_key(&pool, &key1).await.unwrap().unwrap();
        assert_eq!(by_key.key_id, key1);

        let by_pair = store
            .get_user_key_by_user_and_key(&pool, &user_id, &key1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_pair.key_id, key1);

        let listed = store.list_user_keys(&pool, &user_id).await.unwrap();
        assert_eq!(listed.len(), 2);

        {
            let mut conn = pool.acquire().await.unwrap();
            assert!(store
                .delete_user_key(&mut conn, &user_id, &key1)
                .await
                .unwrap());
            assert!(!store
                .delete_user_key(&mut conn, &user_id, &key1)
                .await
                .unwrap());
            assert!(!store
                .delete_user_key(&mut conn, &user_id, &KeyId::new_v7())
                .await
                .unwrap());
        }
        assert!(store.get_user_key(&pool, &key1).await.unwrap().is_none());
        assert_eq!(
            store.list_user_keys(&pool, &user_id).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn single_signing_and_pending_key_lifecycles() {
        let pool = setup_pool().await;
        let store = UserKeyStore;
        let now = OffsetDateTime::now_utc();
        let future = now.unix_timestamp() + 600;
        let user_id = UserId::new_v7();
        let key_id = KeyId::new_v7();
        let signing_id = SessionId::new_v7();

        let user_key_id = {
            let mut conn = pool.acquire().await.unwrap();
            store
                .store_user_key(
                    &mut conn,
                    &StoreUserKeyOwned {
                        user_id: user_id.clone(),
                        key_id: key_id.clone(),
                        enclave_id: EnclaveId::new(1),
                        enclave_key_epoch: 1,
                        encrypted_private_key: vec![0xBB; 32],
                        auth_pubkey: vec![0x03; 33],
                        origin_keygen_session_id: None,
                    },
                    now,
                )
                .await
                .unwrap()
        };

        // Single signing lifecycle
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .create_single_signing_session(
                    &mut conn,
                    &CreateSingleSigningOwned {
                        signing_session_id: signing_id.clone(),
                        user_key_id,
                        encrypted_message: b"msg".to_vec(),
                        encrypted_session_secret: b"sec".to_vec(),
                        signature_type: "schnorr_bip340".to_string(),
                        approval_signature: vec![1; 64],
                        approval_timestamp: now.unix_timestamp(),
                        expires_at: future,
                    },
                    now,
                )
                .await
                .unwrap();
        }

        let created = store
            .get_single_signing_session(&pool, &signing_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(created.status_name, "pending");

        let processable = store
            .get_processable_single_signing_sessions(&pool, 10)
            .await
            .unwrap();
        assert_eq!(processable.len(), 1);
        assert_eq!(processable[0].signing_session_id, signing_id);

        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .mark_single_signing_processing(&mut conn, &signing_id, now)
                .await
                .unwrap();
        }
        let processing = store
            .get_single_signing_session(&pool, &signing_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(processing.status_name, "processing");

        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .update_single_signing_result(&mut conn, &signing_id, Some("enc-sig"), None, now)
                .await
                .unwrap();
        }
        let completed = store
            .get_single_signing_session(&pool, &signing_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(completed.status_name, "completed");
        assert_eq!(completed.encrypted_signature.as_deref(), Some("enc-sig"));

        // Pending key import lifecycle
        let import_key = KeyId::new_v7();
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .create_pending_key_import(
                    &mut conn,
                    &CreatePendingKeyImportOwned {
                        key_id: import_key.clone(),
                        user_id: user_id.clone(),
                        enclave_id: EnclaveId::new(1),
                        enclave_key_epoch: 1,
                        encrypted_private_key: vec![0xCC; 32],
                        auth_pubkey: vec![0x02; 33],
                        expires_at: future,
                    },
                    now,
                )
                .await
                .unwrap();
        }
        let imp = store
            .get_pending_key_import(&pool, &import_key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(imp.status_name, "pending");
        assert_eq!(
            store
                .get_processable_pending_key_imports(&pool, 10)
                .await
                .unwrap()
                .len(),
            1
        );
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .mark_pending_key_import_processing(&mut conn, &import_key, now)
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .get_pending_key_import(&pool, &import_key)
                .await
                .unwrap()
                .unwrap()
                .status_name,
            "processing"
        );

        // Pending key store lifecycle
        let store_key = KeyId::new_v7();
        let store_keygen_session = SessionId::new_v7();
        {
            let mut conn = pool.acquire().await.unwrap();
            sqlx::query(
                "INSERT INTO keygen_sessions (keygen_session_id, status_name, created_at, expires_at, expected_participants, status) VALUES (?, 'completed', ?, ?, '[]', '{}')",
            )
            .bind(&store_keygen_session)
            .bind(now.unix_timestamp())
            .bind(future)
            .execute(&mut *conn)
            .await
            .unwrap();
            store
                .create_pending_key_store(
                    &mut conn,
                    &CreatePendingKeyStoreOwned {
                        key_id: store_key.clone(),
                        user_id,
                        keygen_session_id: store_keygen_session,
                        enclave_id: EnclaveId::new(1),
                        expires_at: future,
                        authorization: "{}".to_string(),
                    },
                    now,
                )
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .get_processable_pending_key_stores(&pool, 10)
                .await
                .unwrap()
                .len(),
            1
        );
        {
            let mut conn = pool.acquire().await.unwrap();
            store
                .fail_pending_key_store(&mut conn, &store_key, "enclave rejected", now)
                .await
                .unwrap();
        }
        let failed = store
            .get_pending_key_store(&pool, &store_key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(failed.status_name, "failed");
        assert_eq!(failed.error_message.as_deref(), Some("enclave rejected"));
    }
}
