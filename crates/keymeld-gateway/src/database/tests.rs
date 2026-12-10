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
    db.execute(move |connection, _| {
        Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(&mut *connection)
                .await?;
            sqlx::query("INSERT INTO keygen_sessions (keygen_session_id, status_name, created_at, expires_at, expected_participants, status) VALUES (?, 'completed', 0, 1, '[]', '{}')")
                .bind(&seed_session_id)
                .execute(&mut *connection)
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();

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
            db.execute(move |connection, _| {
                Box::pin(async move {
                    sqlx::query("INSERT INTO keygen_participants (keygen_session_id, user_id, user_key_id, registered_at) VALUES (?, ?, ?, 0)")
                        .bind(&session_id)
                        .bind(&user_id)
                        .bind(row_id)
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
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
    db.execute(|connection, _| {
        Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(connection)
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();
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
    db.execute(|connection, _| {
        Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(connection)
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();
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
    db.execute(move |connection, _| {
        Box::pin(async move {
            sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 1, '')")
                .execute(&mut *connection)
                .await?;
            sqlx::query("INSERT INTO keygen_sessions (keygen_session_id, status_name, created_at, expires_at, expected_participants, status) VALUES (?, 'completed', 0, 1, '[]', '{}')")
                .bind(&seed_session_id)
                .execute(&mut *connection)
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();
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
    db.execute(move |connection, _| {
        Box::pin(async move {
            sqlx::query("INSERT INTO keygen_participants (keygen_session_id, user_id, user_key_id, registered_at) VALUES (?, ?, ?, 0)")
                .bind(&seed_session_id)
                .bind(&seed_user_id)
                .bind(registration)
                .execute(connection)
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();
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

/// Pure SQL store modules can be unit-tested directly against a raw SQLite
/// connection without spinning up the `sole-writer` runtime.
#[tokio::test]
async fn pure_store_modules_work_directly_on_sqlite_connection() {
    use sqlx::Connection;

    let mut conn = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    store::initialize_writer_connection(&mut conn)
        .await
        .unwrap();

    let now = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

    let request_auth = RequestAuthStore;
    request_auth
        .claim_nonce(&mut conn, "nonce-1", 1_700_000_000, now)
        .await
        .unwrap();
    assert!(matches!(
        request_auth
            .claim_nonce(&mut conn, "nonce-1", 1_700_000_000, now)
            .await,
        Err(ApiError::Unauthorized(_))
    ));

    let enclaves = EnclaveStore;
    enclaves
        .update_health(
            &mut conn,
            &UpdateEnclaveHealthOwned {
                enclave_id: 1,
                is_healthy: true,
                public_key: Some("pk".to_string()),
                cache_duration_secs: 60,
                attestation_document: None,
                key_epoch: Some(1),
                key_generation_time: Some(1),
                startup_time: Some(1),
                active_sessions: Some(0),
            },
            now,
        )
        .await
        .unwrap();
    enclaves
        .store_master_key(&mut conn, EnclaveId::from(1), &[1, 2], &[3, 4], "kms-key")
        .await
        .unwrap();
    let epoch: i64 =
        sqlx::query_scalar("SELECT key_epoch FROM enclave_master_keys WHERE enclave_id = 1")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(epoch, 1);

    let keys = UserKeyStore;
    let key_id = KeyId::new_v7();
    let user_id = UserId::new_v7();
    keys.reserve_key_slot(
        &mut conn,
        &ReserveKeySlotOwned {
            key_id: key_id.clone(),
            user_id,
            enclave_id: EnclaveId::from(1),
            enclave_key_epoch: 1,
            expires_at: 1_700_000_600,
            auth_pubkey: vec![2; 33],
        },
        now,
    )
    .await
    .unwrap();
    keys.move_reserved_to_pending_import(&mut conn, &key_id, &[9], &[2; 33], 1_700_000_600, now)
        .await
        .unwrap();
    keys.complete_pending_key_import(&mut conn, &key_id, now)
        .await
        .unwrap();
    let stored_keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_keys WHERE key_id = ?")
        .bind(&key_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(stored_keys, 1);

    let sessions = SessionStore;
    let expired_session = SessionId::new_v7();
    sqlx::query(
        "INSERT INTO keygen_sessions (keygen_session_id, status_name, created_at, expires_at, expected_participants, status) \
         VALUES (?, 'reserved', 0, 1699999999, '[]', '{}')",
    )
    .bind(&expired_session)
    .execute(&mut conn)
    .await
    .unwrap();
    assert_eq!(
        sessions
            .cleanup_expired_keygen(&mut conn, now)
            .await
            .unwrap(),
        1
    );
}

/// SQLite 3.51.3 fixed the WAL-reset bug: two connections that write or checkpoint one WAL
/// database at the same instant (the gateway and Litestream) could corrupt it.
#[tokio::test]
async fn bundled_sqlite_has_the_wal_reset_fix() {
    let (db, _directory) = create_test_db().await;
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(db.db.readers())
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
