//! Pure SQLite store modules — all SQL queries live under this module with
//! zero `sole-writer`, channel, or queue plumbing.
//!
//! Reads accept `&SqlitePool` (enforced read-only) and writes accept
//! `&mut SqliteConnection` (inside `sole-writer`'s transaction).

pub(crate) mod enclaves;
pub(crate) mod keys;
pub(crate) mod request_auth;
pub(crate) mod sessions;

use crate::errors::ApiError;
use anyhow::{Context, Result};
use sqlx::{SqliteConnection, SqlitePool};
use time::OffsetDateTime;
use tracing::error;

pub(crate) use enclaves::EnclaveStore;
pub(crate) use keys::UserKeyStore;
pub(crate) use request_auth::RequestAuthStore;
pub(crate) use sessions::SessionStore;

pub(crate) fn unix_timestamp_u64(now: OffsetDateTime) -> Result<u64, ApiError> {
    u64::try_from(now.unix_timestamp())
        .map_err(|_| ApiError::Internal("System clock precedes Unix epoch".to_string()))
}

/// Apply KeyMeld's writer connection tuning pragmas and run embedded SQLx migrations.
pub(crate) async fn initialize_writer_connection(connection: &mut SqliteConnection) -> Result<()> {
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
}

/// Verify SQLite page structure integrity via `PRAGMA quick_check`.
pub(crate) async fn check_integrity(pool: &SqlitePool) -> Result<(), ApiError> {
    let rows: Vec<String> = sqlx::query_scalar("PRAGMA quick_check;")
        .fetch_all(pool)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_timestamp_u64_converts_positive_and_rejects_negative() {
        let ts = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_eq!(unix_timestamp_u64(ts).unwrap(), 1_700_000_000);

        let before_epoch = OffsetDateTime::from_unix_timestamp(-1).unwrap();
        assert!(unix_timestamp_u64(before_epoch).is_err());
    }

    #[tokio::test]
    async fn check_integrity_succeeds_on_valid_pool_and_errors_on_closed_pool() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        check_integrity(&pool).await.unwrap();
        pool.close().await;
        assert!(check_integrity(&pool).await.is_err());
    }
}
