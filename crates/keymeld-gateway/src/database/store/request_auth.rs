//! Pure SQL store for request authentication replay nonces.

use crate::errors::ApiError;
use keymeld_core::request_auth::{validate_timestamp, MAX_AUTH_AGE_SECS};
use sqlx::SqliteConnection;
use time::OffsetDateTime;

#[derive(Clone, Default)]
pub(crate) struct RequestAuthStore;

impl RequestAuthStore {
    /// Atomically consume a verified proof. A persistent unique constraint is the
    /// replay authority; an in-memory cache is only an optimization.
    pub(crate) async fn claim_nonce(
        &self,
        connection: &mut SqliteConnection,
        nonce_key: &str,
        timestamp: u64,
        now: OffsetDateTime,
    ) -> Result<(), ApiError> {
        let now = u64::try_from(now.unix_timestamp())
            .map_err(|_| ApiError::unauthorized("System clock precedes Unix epoch"))?;
        validate_timestamp(timestamp, now).map_err(|e| ApiError::unauthorized(e.to_string()))?;
        let expires_at = i64::try_from(timestamp.saturating_add(MAX_AUTH_AGE_SECS))
            .map_err(|_| ApiError::unauthorized("Invalid authentication expiry"))?;
        sqlx::query("DELETE FROM request_auth_nonces WHERE expires_at < ?")
            .bind(now as i64)
            .execute(&mut *connection)
            .await?;
        let claim = sqlx::query(
            "INSERT INTO request_auth_nonces (nonce_key, expires_at) VALUES (?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(nonce_key)
        .bind(expires_at)
        .execute(&mut *connection)
        .await?;
        if claim.rows_affected() != 1 {
            return Err(ApiError::unauthorized("Authentication proof already used"));
        }
        Ok(())
    }
}
