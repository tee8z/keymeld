//! Pure SQL store for enclave health cache and KMS master keys.

use crate::{
    database::models::{EnclaveHealthInfo, EnclaveMasterKeyRecord, UpdateEnclaveHealthOwned},
    errors::ApiError,
};
use keymeld_core::identifiers::EnclaveId;
use sqlx::{SqliteConnection, SqlitePool};
use time::OffsetDateTime;

#[derive(Clone, Default)]
pub(crate) struct EnclaveStore;

impl EnclaveStore {
    pub(crate) async fn update_health(
        &self,
        connection: &mut SqliteConnection,
        params: &UpdateEnclaveHealthOwned,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let current_time = now.unix_timestamp();
        let expires_at = current_time.saturating_add(params.cache_duration_secs);
        let public_key_value = params
            .public_key
            .clone()
            .unwrap_or_else(|| "unavailable".to_string());
        let enclave_id_i32 = i32::try_from(params.enclave_id)
            .map_err(|_| ApiError::bad_request("Enclave ID exceeds supported range"))?;
        let is_healthy = params.is_healthy;
        let attestation_doc = params.attestation_document.clone().unwrap_or_default();
        let key_epoch = params.key_epoch.unwrap_or(1);
        let key_generation_time = params.key_generation_time.unwrap_or(0);
        let startup_time = params.startup_time.unwrap_or(current_time);
        let active_sessions = params.active_sessions.unwrap_or(0);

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
    }

    pub(crate) async fn get_health(
        &self,
        pool: &SqlitePool,
        enclave_id: u32,
    ) -> Result<Option<EnclaveHealthInfo>, ApiError> {
        let enclave_id_i32 = i32::try_from(enclave_id)
            .map_err(|_| ApiError::bad_request("Enclave ID exceeds supported range"))?;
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
        .bind(enclave_id_i32)
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }

    pub(crate) async fn get_all_health(
        &self,
        pool: &SqlitePool,
    ) -> Result<Vec<EnclaveHealthInfo>, ApiError> {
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
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }

    pub(crate) async fn invalidate_cache(
        &self,
        connection: &mut SqliteConnection,
        enclave_id: u32,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let current_time = now.unix_timestamp();
        let enclave_id_i32 = i32::try_from(enclave_id)
            .map_err(|_| ApiError::bad_request("Enclave ID exceeds supported range"))?;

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
    }

    pub(crate) async fn store_master_key(
        &self,
        connection: &mut SqliteConnection,
        enclave_id: EnclaveId,
        kms_encrypted_dek: &[u8],
        encrypted_private_key: &[u8],
        kms_key_id: &str,
    ) -> Result<(), ApiError> {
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
    }

    /// Uses runtime query_as for custom FromRow type
    pub(crate) async fn get_master_key(
        &self,
        pool: &SqlitePool,
        enclave_id: EnclaveId,
    ) -> Result<Option<EnclaveMasterKeyRecord>, ApiError> {
        let row = sqlx::query_as::<_, EnclaveMasterKeyRecord>(
            r#"SELECT kms_encrypted_dek, encrypted_private_key, kms_key_id, key_epoch
             FROM enclave_master_keys
             WHERE enclave_id = ?"#,
        )
        .bind(i64::from(enclave_id))
        .fetch_optional(pool)
        .await?;

        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::store::initialize_writer_connection;

    #[tokio::test]
    async fn enclave_store_get_all_health_and_invalidate_cache() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        initialize_writer_connection(&mut conn).await.unwrap();

        let store = EnclaveStore;
        let t0 = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        store
            .update_health(
                &mut conn,
                &UpdateEnclaveHealthOwned {
                    enclave_id: 1,
                    public_key: Some("02abcd".to_string()),
                    is_healthy: true,
                    cache_duration_secs: 600,
                    attestation_document: Some("doc".to_string()),
                    key_epoch: Some(1),
                    key_generation_time: Some(1_700_000_000),
                    startup_time: Some(1_700_000_000),
                    active_sessions: Some(2),
                },
                t0,
            )
            .await
            .unwrap();
        drop(conn);

        let all = store.get_all_health(&pool).await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].enclave_id, 1);
        assert_eq!(all[0].expires_at, 1_700_000_600);

        let mut conn = pool.acquire().await.unwrap();
        let t1 = OffsetDateTime::from_unix_timestamp(1_700_000_050).unwrap();
        store.invalidate_cache(&mut conn, 1, t1).await.unwrap();
        drop(conn);

        let after = store.get_health(&pool, 1).await.unwrap().unwrap();
        assert_eq!(after.expires_at, 1_700_000_050);
    }
}
