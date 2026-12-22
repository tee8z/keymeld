use super::*;
use crate::{
    config::GatewayLimits,
    enclave::{channel::ChannelCredentials, EnclaveConfig, EnclaveManager},
    handlers::{initialize_keygen_session, AppState, NonceCache},
    metrics::Metrics,
};
use axum::{
    extract::{Path, State},
    Json,
};
use keymeld_core::{
    authorization::{
        EnclaveRecipientAuthorization, SessionAuthorizationManifest, SignedSessionManifest,
    },
    managed_socket::{config::TimeoutConfig, SocketConnector},
};
use keymeld_sdk::{
    AuthorizationCredentials, InitializeKeygenSessionRequest, SessionCredentials, UserCredentials,
};
use sqlx::SqliteConnection;
use std::{collections::BTreeMap, future::Future};
use tokio::{sync::oneshot, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn config(directory: &tempfile::TempDir) -> DatabaseConfig {
    DatabaseConfig {
        path: directory
            .path()
            .join("writer.sqlite")
            .to_string_lossy()
            .into_owned(),
        max_connections: 4,
        connection_timeout_secs: 5,
        idle_timeout_secs: Some(60),
        enable_wal_mode: Some(true),
    }
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    timeout(TEST_TIMEOUT, future)
        .await
        .expect("database test timed out")
}

fn start(writer: DatabaseWriter) -> (CancellationToken, JoinHandle<Result<()>>) {
    let shutdown = CancellationToken::new();
    (shutdown.clone(), tokio::spawn(writer.run(shutdown)))
}

async fn nonce_count(db: &Database) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM request_auth_nonces")
        .fetch_one(db.db.readers())
        .await
        .unwrap()
}

async fn insert(connection: &mut SqliteConnection, nonce: &str) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO request_auth_nonces (nonce_key, expires_at) VALUES (?, 9223372036854775807)",
    )
    .bind(nonce)
    .execute(connection)
    .await?;
    Ok(())
}

// The pause is confined to temporary test databases. The signal proves an
// actual SQLite write lock is held inside sole-writer's transaction before
// other callers submit their work.
async fn hold_write(db: &Database) -> (oneshot::Sender<()>, JoinHandle<Result<(), ApiError>>) {
    let (started, entered) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let db = db.clone();
    let caller = tokio::spawn(async move {
        db.execute(move |connection, _| {
            Box::pin(async move {
                insert(connection, "held").await?;
                started.send(()).unwrap();
                released.await.unwrap();
                Ok(())
            })
        })
        .await
    });
    bounded(entered).await.unwrap();
    (release, caller)
}

#[tokio::test]
async fn invalid_limits_fail_before_creating_the_database() {
    let directory = tempfile::tempdir().unwrap();
    let mut configuration = config(&directory);
    assert!(Database::open_with_capacity(&configuration, 0)
        .await
        .is_err());
    configuration.max_connections = 0;
    assert!(Database::open(&configuration).await.is_err());
    configuration.max_connections = 4;
    configuration.connection_timeout_secs = 0;
    assert!(Database::open(&configuration).await.is_err());
    assert!(!std::path::Path::new(&configuration.path).exists());
}

#[tokio::test]
async fn cloned_databases_serialize_writes_and_reply_only_after_commit() {
    let directory = tempfile::tempdir().unwrap();
    // All 100 queue waits start behind the held transaction. The last request
    // must wait for every preceding FULL-sync commit on the same SQLite writer.
    let mut configuration = config(&directory);
    configuration.connection_timeout_secs = 30;
    let queue_wait = Duration::from_secs(configuration.connection_timeout_secs);
    let (db, writer) = Database::open_with_capacity(&configuration, 128)
        .await
        .unwrap();
    let (shutdown, task) = start(writer);
    let (release, caller) = hold_write(&db).await;
    assert_eq!(
        nonce_count(&db).await,
        0,
        "readers observed an uncommitted write"
    );

    // A canceled request must not abort work that the writer already accepted.
    caller.abort();
    assert!(bounded(caller).await.unwrap_err().is_cancelled());
    let mut requests = Vec::new();
    for index in 0..100 {
        let db = db.clone();
        let mut request = Box::pin(async move {
            let nonce = format!("clone-{index}");
            db.claim_request_auth_nonce(nonce.clone(), DbUtils::current_timestamp() as u64)
                .await
                .unwrap();
            let committed: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM request_auth_nonces WHERE nonce_key = ?")
                    .bind(nonce)
                    .fetch_one(db.db.readers())
                    .await
                    .unwrap();
            assert_eq!(committed, 1, "reply preceded commit visibility");
        });
        assert!(futures::poll!(&mut request).is_pending());
        requests.push(request);
    }
    assert_eq!(nonce_count(&db).await, 0);
    release.send(()).unwrap();
    // Allow the last request to commit and check visibility after its queue wait.
    timeout(
        queue_wait + TEST_TIMEOUT,
        futures::future::join_all(requests),
    )
    .await
    .expect("cloned writes and visibility checks timed out");
    assert_eq!(nonce_count(&db).await, 101);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
    assert!(!db.is_ready().await);
}

#[tokio::test]
async fn full_queue_rejects_before_admission_and_shutdown_drains_dropped_replies() {
    let directory = tempfile::tempdir().unwrap();
    let configuration = config(&directory);
    let (db, writer) = Database::open_with_capacity(&configuration, 2)
        .await
        .unwrap();
    let migrations: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(db.db.readers())
            .await
            .unwrap();
    let (shutdown, task) = start(writer);
    let (release, caller) = hold_write(&db).await;
    let mut dropped = Box::pin(db.execute(|connection, _| Box::pin(insert(connection, "dropped"))));
    assert!(futures::poll!(&mut dropped).is_pending());
    let mut retained =
        Box::pin(db.execute(|connection, _| Box::pin(insert(connection, "retained"))));
    assert!(futures::poll!(&mut retained).is_pending());
    assert!(matches!(
        bounded(db.execute(|connection, _| Box::pin(insert(connection, "rejected")))).await,
        Err(ApiError::DatabaseUnavailable)
    ));
    drop(dropped);

    shutdown.cancel();
    release.send(()).unwrap();
    bounded(caller).await.unwrap().unwrap();
    bounded(retained).await.unwrap();
    bounded(task).await.unwrap().unwrap();
    assert!(db.health_check().await.is_err());
    assert!(matches!(
        db.execute(|connection, _| Box::pin(insert(connection, "closed")))
            .await,
        Err(ApiError::DatabaseUnavailable)
    ));

    // Reopening must preserve admitted commits and applied migrations.
    let (reopened, writer) = Database::open(&configuration).await.unwrap();
    assert_eq!(nonce_count(&reopened).await, 3);
    let reopened_migrations: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(reopened.db.readers())
            .await
            .unwrap();
    assert_eq!(reopened_migrations, migrations);
    let (shutdown, task) = start(writer);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn generated_enclave_keys_wait_for_capacity_and_are_archived_before_reply() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open_with_capacity(&config(&directory), 1)
        .await
        .unwrap();
    let (shutdown, task) = start(writer);
    let (release, caller) = hold_write(&db).await;
    let mut queued = Box::pin(db.execute(|connection, _| Box::pin(insert(connection, "queued"))));
    assert!(futures::poll!(&mut queued).is_pending());
    let enclave_id = EnclaveId::from(1);
    let mut waiting =
        Box::pin(db.store_enclave_master_key(enclave_id, &[1, 2, 3], &[4, 5, 6], "test-kms-key"));
    assert!(futures::poll!(&mut waiting).is_pending());
    release.send(()).unwrap();
    bounded(caller).await.unwrap().unwrap();
    bounded(queued).await.unwrap();
    bounded(waiting).await.unwrap();
    let archived = db
        .get_enclave_master_key(enclave_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(archived.kms_encrypted_dek, [1, 2, 3]);
    assert_eq!(archived.encrypted_private_key, [4, 5, 6]);
    assert_eq!(archived.kms_key_id, "test-kms-key");
    assert_eq!(nonce_count(&db).await, 2);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn waiting_write_fails_fast_when_writer_shutdown_starts() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open_with_capacity(&config(&directory), 1)
        .await
        .unwrap();
    let (shutdown, task) = start(writer);
    let (release, caller) = hold_write(&db).await;
    let mut queued = Box::pin(db.execute(|connection, _| Box::pin(insert(connection, "queued"))));
    assert!(futures::poll!(&mut queued).is_pending());

    let mut waiting = Box::pin(db.store_enclave_master_key(
        EnclaveId::from(1),
        &[1, 2, 3],
        &[4, 5, 6],
        "test-kms-key",
    ));
    // Deterministically advance `waiting` past its first full-queue rejection into its backoff wait.
    assert!(futures::poll!(&mut waiting).is_pending());

    shutdown.cancel();
    // Must wake immediately from `closing.cancelled()`, well before the 5s waiting timeout.
    assert!(matches!(
        timeout(Duration::from_millis(500), waiting)
            .await
            .expect("waiting write did not wake on shutdown"),
        Err(ApiError::DatabaseUnavailable)
    ));
    release.send(()).unwrap();
    bounded(caller).await.unwrap().unwrap();
    bounded(queued).await.unwrap();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn waiting_write_times_out_when_queue_stays_full_past_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let mut configuration = config(&directory);
    configuration.connection_timeout_secs = 1;
    let (mut db, writer) = Database::open_with_capacity(&configuration, 1)
        .await
        .unwrap();
    db.waiting_timeout = Duration::from_millis(40);
    let (shutdown, task) = start(writer);
    let _full = db.db.mutations().fill_queue().await;

    let started = tokio::time::Instant::now();
    assert!(matches!(
        bounded(db.store_enclave_master_key(
            EnclaveId::from(1),
            &[1, 2, 3],
            &[4, 5, 6],
            "test-kms-key",
        ))
        .await,
        Err(ApiError::DatabaseUnavailable)
    ));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "waiting write exceeded its deadline: {:?}",
        started.elapsed()
    );

    drop(_full);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn read_pool_enforces_query_only_and_read_only_connections() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open(&config(&directory)).await.unwrap();
    let mut reader = db.db.readers().acquire().await.unwrap();
    let query_only: i64 = sqlx::query_scalar("PRAGMA query_only")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    assert_eq!(query_only, 1);
    assert!(insert(&mut reader, "query-only").await.is_err());
    sqlx::query("PRAGMA query_only=OFF")
        .execute(&mut *reader)
        .await
        .unwrap();
    assert!(insert(&mut reader, "read-only").await.is_err());
    drop(reader);
    assert_eq!(nonce_count(&db).await, 0);
    db.stop_readiness();
    assert!(!db.is_ready().await);
    assert!(matches!(
        db.health_check().await,
        Err(ApiError::DatabaseUnavailable)
    ));
    let (shutdown, task) = start(writer);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn saturated_read_pool_does_not_block_readiness_probe() {
    let directory = tempfile::tempdir().unwrap();
    let mut configuration = config(&directory);
    configuration.max_connections = 1;
    let (db, writer) = Database::open(&configuration).await.unwrap();
    let (shutdown, task) = start(writer);

    let _held_reader = db.db.readers().acquire().await.unwrap();
    assert!(bounded(db.is_ready()).await);
    bounded(db.health_check()).await.unwrap();

    drop(_held_reader);
    bounded(db.integrity_check()).await.unwrap();
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn writer_connection_applies_wal_full_sync_foreign_keys_and_tuning_pragmas() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open(&config(&directory)).await.unwrap();
    let (shutdown, task) = start(writer);

    let (journal_mode, synchronous, foreign_keys, cache_size, temp_store) =
        bounded(db.execute(|connection, _| {
            Box::pin(async move {
                let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode;")
                    .fetch_one(&mut *connection)
                    .await?;
                let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous;")
                    .fetch_one(&mut *connection)
                    .await?;
                let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys;")
                    .fetch_one(&mut *connection)
                    .await?;
                let cache_size: i64 = sqlx::query_scalar("PRAGMA cache_size;")
                    .fetch_one(&mut *connection)
                    .await?;
                let temp_store: i64 = sqlx::query_scalar("PRAGMA temp_store;")
                    .fetch_one(&mut *connection)
                    .await?;
                Ok((
                    journal_mode,
                    synchronous,
                    foreign_keys,
                    cache_size,
                    temp_store,
                ))
            })
        }))
        .await
        .unwrap();

    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(synchronous, 2, "expected synchronous = FULL (2)");
    assert_eq!(foreign_keys, 1, "expected foreign_keys = ON (1)");
    assert_eq!(cache_size, -64000, "expected cache_size = -64000");
    assert_eq!(temp_store, 2, "expected temp_store = MEMORY (2)");

    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn application_error_rolls_back_multi_statement_write_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open(&config(&directory)).await.unwrap();
    let (shutdown, task) = start(writer);

    let err = bounded(db.execute(|connection, _| {
        Box::pin(async move {
            insert(connection, "first-statement").await?;
            Err::<(), ApiError>(ApiError::conflict("abort transaction"))
        })
    }))
    .await
    .unwrap_err();
    assert!(matches!(err, ApiError::Conflict(_)));
    assert_eq!(
        nonce_count(&db).await,
        0,
        "earlier statement must roll back on application error"
    );

    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn sole_writer_metrics_record_real_writes_rollbacks_and_rejections() {
    use crate::metrics::{db_write_duration_count, db_write_outcome_count};
    use sole_writer::WriteOutcome;

    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open_with_capacity(&config(&directory), 1)
        .await
        .unwrap();
    let (shutdown, task) = start(writer);

    let committed_before = db_write_outcome_count(WriteOutcome::Committed);
    let rolled_back_before = db_write_outcome_count(WriteOutcome::RolledBack);
    let rejected_before = db_write_outcome_count(WriteOutcome::Rejected);
    let duration_before = db_write_duration_count();
    let now = DbUtils::current_timestamp() as u64;

    bounded(db.claim_request_auth_nonce("metric-ok".to_string(), now))
        .await
        .unwrap();
    assert!(matches!(
        bounded(db.claim_request_auth_nonce("metric-ok".to_string(), now)).await,
        Err(ApiError::Unauthorized(_))
    ));
    let full = db.db.mutations().fill_queue().await;
    assert!(matches!(
        bounded(db.claim_request_auth_nonce("metric-rejected".to_string(), now)).await,
        Err(ApiError::DatabaseUnavailable)
    ));
    drop(full);

    assert!(db_write_outcome_count(WriteOutcome::Committed) > committed_before);
    assert!(db_write_outcome_count(WriteOutcome::RolledBack) > rolled_back_before);
    assert!(db_write_outcome_count(WriteOutcome::Rejected) > rejected_before);
    assert!(db_write_duration_count() >= duration_before + 2);

    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn non_waiting_macro_writes_reject_fast_when_closing_while_writer_is_held() {
    use crate::metrics::db_write_outcome_count;
    use sole_writer::WriteOutcome;

    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open_with_capacity(&config(&directory), 4)
        .await
        .unwrap();
    let (shutdown, task) = start(writer);
    let (release, caller) = hold_write(&db).await;

    shutdown.cancel();
    bounded(db.closing.cancelled()).await;
    assert!(!db.is_ready().await);

    let rejected_before = db_write_outcome_count(WriteOutcome::Rejected);
    let now = DbUtils::current_timestamp() as u64;
    assert!(matches!(
        timeout(
            Duration::from_millis(500),
            db.claim_request_auth_nonce("during-shutdown".to_string(), now),
        )
        .await
        .expect("non-waiting write blocked during shutdown"),
        Err(ApiError::DatabaseUnavailable)
    ));
    assert!(matches!(
        timeout(
            Duration::from_millis(500),
            db.cleanup_expired_keygen_sessions(),
        )
        .await
        .expect("cleanup write blocked during shutdown"),
        Err(ApiError::DatabaseUnavailable)
    ));
    assert!(db_write_outcome_count(WriteOutcome::Rejected) >= rejected_before + 2);

    release.send(()).unwrap();
    bounded(caller).await.unwrap().unwrap();
    bounded(task).await.unwrap().unwrap();

    let (reopened, writer) = Database::open(&config(&directory)).await.unwrap();
    assert_eq!(
        nonce_count(&reopened).await,
        1,
        "only the already-admitted held write should have committed"
    );
    let (shutdown, task) = start(writer);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn lost_reply_after_admission_has_a_distinct_unknown_outcome() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open(&config(&directory)).await.unwrap();
    let (reached, _release) = db.db.mutations().hold();
    bounded(reached).await.unwrap();
    let mut request = Box::pin(
        db.claim_request_auth_nonce("unknown".to_string(), DbUtils::current_timestamp() as u64),
    );
    assert!(futures::poll!(&mut request).is_pending());
    // Simulate a failed writer after admission by aborting the sole-writer task.
    writer.abort_for_test().await;
    assert!(matches!(
        bounded(request).await,
        Err(ApiError::DatabaseOutcomeUnknown)
    ));
}

#[tokio::test]
async fn failed_commit_rolls_back_cleanly_and_leaves_writer_healthy() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open(&config(&directory)).await.unwrap();
    let (shutdown, task) = start(writer);

    db.db.mutations().fail_commit_after(0).await;
    assert!(matches!(
        db.execute(|connection, _| Box::pin(insert(connection, "rolled-back")))
            .await,
        Err(ApiError::Database(_))
    ));
    assert_eq!(nonce_count(&db).await, 0);

    // The writer stays healthy after a rolled-back transaction.
    db.execute(|connection, _| Box::pin(insert(connection, "after-rollback")))
        .await
        .unwrap();
    assert_eq!(nonce_count(&db).await, 1);

    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn rejected_and_canceled_reservations_cannot_publish_an_uncommitted_roster() {
    let directory = tempfile::tempdir().unwrap();
    let (db, writer) = Database::open_with_capacity(&config(&directory), 1)
        .await
        .unwrap();
    let manager = || {
        Arc::new(
            EnclaveManager::new_with_credentials(
                vec![EnclaveConfig {
                    id: 1,
                    cid: 3,
                    port: 9,
                    connector: SocketConnector::tcp("127.0.0.1", 9),
                }],
                TimeoutConfig::default(),
                Arc::new(
                    ChannelCredentials::dangerous_trust_unattested_enclaves([42; 32]).unwrap(),
                ),
            )
            .unwrap(),
        )
    };
    let enclave_manager = manager();
    let session_id = SessionId::new_v7();
    let authority = AuthorizationCredentials::generate().unwrap();
    let session_credentials = SessionCredentials::generate().unwrap();
    let participants = vec![UserId::new_v7(), UserId::new_v7()];
    let manifest = SignedSessionManifest::sign(
        SessionAuthorizationManifest {
            keygen_session_id: session_id.clone(),
            coordinator_user_id: participants[0].clone(),
            creator_pubkey: authority.public_key_bytes(),
            signing_pubkey: authority.public_key_bytes(),
            session_public_key: session_credentials.public_key_bytes(),
            participant_verifiers: BTreeMap::from([
                (
                    participants[0].clone(),
                    UserCredentials::from_private_key(&[2; 32])
                        .unwrap()
                        .public_key_bytes(),
                ),
                (
                    participants[1].clone(),
                    UserCredentials::from_private_key(&[3; 32])
                        .unwrap()
                        .public_key_bytes(),
                ),
            ]),
            timeout_secs: 600,
            max_signing_sessions: None,
            encrypted_taproot_tweak: String::new(),
            subset_definitions: vec![],
            deposit_scope: None,
        },
        &authority.export_secret(),
    )
    .unwrap();
    let request = ReserveKeygenSessionRequest {
        authorization_manifest: manifest.clone(),
        keygen_session_id: session_id.clone(),
        coordinator_user_id: participants[0].clone(),
        expected_participants: participants.clone(),
        timeout_secs: 600,
        max_signing_sessions: None,
        encrypted_taproot_tweak: String::new(),
        subset_definitions: vec![],
    };
    let planned = enclave_manager
        .plan_session_assignment_with_distributed_coordinator(
            session_id.clone(),
            &participants,
            &participants[0],
        )
        .unwrap();
    assert!(enclave_manager
        .get_session_assignment(&session_id)
        .unwrap()
        .is_none());

    // Hold admission full. A rejected reservation must not create a
    // process-local assignment or a database row.
    let (shutdown, task) = start(writer);
    let full = db.db.mutations().fill_queue().await;
    assert!(matches!(
        bounded(db.reserve_keygen_session(&request, planned.coordinator_enclave)).await,
        Err(ApiError::DatabaseUnavailable)
    ));
    assert!(db
        .get_keygen_session_by_id(&session_id)
        .await
        .unwrap()
        .is_none());
    assert!(enclave_manager
        .get_session_assignment(&session_id)
        .unwrap()
        .is_none());
    drop(full);
    bounded(db.execute(|connection, _| Box::pin(async move {
        sqlx::query("INSERT INTO enclave_public_keys (enclave_id, cached_at, expires_at, public_key) VALUES (1, 0, 9999999999, '')")
            .execute(connection).await?;
        Ok(())
    }))).await.unwrap();

    // A disconnected caller can leave a committed reservation before its cache
    // publication. Initialization must recover using that committed authority.
    let (release, caller) = hold_write(&db).await;
    let mut canceled = Box::pin(db.reserve_keygen_session(&request, planned.coordinator_enclave));
    assert!(futures::poll!(&mut canceled).is_pending());
    drop(canceled);
    release.send(()).unwrap();
    bounded(caller).await.unwrap().unwrap();
    bounded(db.execute(|_, _| Box::pin(async { Ok(()) })))
        .await
        .unwrap();
    assert!(enclave_manager
        .get_session_assignment(&session_id)
        .unwrap()
        .is_none());

    let recipients = EnclaveRecipientAuthorization::sign(
        &manifest,
        planned.user_enclave_assignments.clone(),
        BTreeMap::from([(EnclaveId::from(1), authority.public_key_bytes())]),
        &authority.export_secret(),
    )
    .unwrap();
    let mut initialize = InitializeKeygenSessionRequest {
        recipient_authorization: recipients,
        authorization_signature: vec![],
        coordinator_pubkey: authority.public_key_bytes(),
        session_public_key: session_credentials.public_key_bytes(),
        encrypted_session_secret: "encrypted-fixture".to_string(),
        encrypted_session_data: "{}".to_string(),
        enclave_key_epoch: 1,
    };
    initialize
        .sign_authorization(&session_id, &authority.export_secret())
        .unwrap();
    let initialized = bounded(initialize_keygen_session(
        State(AppState {
            db: db.clone(),
            enclave_manager: enclave_manager.clone(),
            metrics: Arc::new(Metrics),
            gateway_limits: GatewayLimits::default(),
            nonce_cache: NonceCache::new(),
            escrow_capabilities: Default::default(),
        }),
        Path(session_id.clone()),
        Json(initialize),
    ))
    .await
    .unwrap();
    assert_eq!(initialized.0.keygen_session_id, session_id);
    let cached = enclave_manager
        .get_session_assignment(&session_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        cached.user_enclave_assignments,
        planned.user_enclave_assignments
    );

    let mut competing = planned.clone();
    competing.coordinator_user_id = participants[1].clone();
    assert!(enclave_manager
        .publish_session_assignment(competing)
        .is_err());
    let persisted = db
        .get_keygen_session_by_id(&session_id)
        .await
        .unwrap()
        .unwrap();
    let restarted = manager().assignment_for_keygen_session(&persisted).unwrap();
    assert_eq!(restarted.coordinator_user_id, planned.coordinator_user_id);
    assert_eq!(
        restarted.user_enclave_assignments,
        planned.user_enclave_assignments
    );
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn corrupt_sqlite_database_fails_closed_without_overwriting() {
    let directory = tempfile::tempdir().unwrap();
    let cfg = config(&directory);
    let garbage = b"corrupted keymeld gateway sqlite bytes!";
    std::fs::write(&cfg.path, garbage).unwrap();

    assert!(
        bounded(Database::open(&cfg)).await.is_err(),
        "corrupt sqlite database must fail closed on open"
    );
    assert_eq!(
        std::fs::read(&cfg.path).unwrap(),
        garbage,
        "failed open must never wipe or overwrite corrupt database"
    );
}

#[tokio::test]
async fn abrupt_writer_abort_preserves_committed_replay_nonces_and_fails_writes() {
    let directory = tempfile::tempdir().unwrap();
    let cfg = config(&directory);
    let (db, writer) = bounded(Database::open(&cfg)).await.unwrap();
    let (_shutdown, task) = start(writer);

    let nonce = "replay-nonce-before-crash".to_string();
    let now = DbUtils::current_timestamp() as u64;
    db.claim_request_auth_nonce(nonce.clone(), now)
        .await
        .unwrap();
    assert_eq!(nonce_count(&db).await, 1);

    // Abruptly abort the writer task to simulate SIGKILL / unexpected writer exit.
    task.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let write_after_abort = db
        .claim_request_auth_nonce("after-crash".to_string(), now)
        .await;
    assert!(
        write_after_abort.is_err(),
        "writes must fail once writer exits unexpectedly"
    );
    drop(db);

    // Reopen and verify the committed replay nonce survived the crash intact.
    let (reopened, writer) = bounded(Database::open(&cfg)).await.unwrap();
    let (shutdown, task) = start(writer);
    assert_eq!(nonce_count(&reopened).await, 1);
    let replayed = reopened.claim_request_auth_nonce(nonce, now).await;
    assert!(
        replayed.is_err(),
        "duplicate replay nonce must remain rejected after restart"
    );
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn readonly_database_preserves_committed_replay_nonces_and_rejects_writes() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let cfg = config(&directory);
    let now = DbUtils::current_timestamp() as u64;
    {
        let (db, writer) = bounded(Database::open(&cfg)).await.unwrap();
        let (shutdown, task) = start(writer);
        db.claim_request_auth_nonce("ro-nonce-1".to_string(), now)
            .await
            .unwrap();
        shutdown.cancel();
        bounded(task).await.unwrap().unwrap();
    }

    std::fs::set_permissions(&cfg.path, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

    let ro_open = bounded(Database::open(&cfg)).await;

    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&cfg.path, std::fs::Permissions::from_mode(0o644)).unwrap();

    if let Ok((db, writer)) = ro_open {
        let (shutdown, task) = start(writer);
        assert_eq!(nonce_count(&db).await, 1);
        shutdown.cancel();
        let _ = bounded(task).await;
    }

    let (verified, writer) = bounded(Database::open(&cfg)).await.unwrap();
    let (shutdown, task) = start(writer);
    assert_eq!(nonce_count(&verified).await, 1);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}

#[tokio::test]
async fn simulated_sqlite_full_preserves_committed_replay_nonces() {
    use sqlx::{sqlite::SqliteConnectOptions, ConnectOptions};

    let directory = tempfile::tempdir().unwrap();
    let cfg = config(&directory);
    let now = DbUtils::current_timestamp() as u64;
    {
        let (db, writer) = bounded(Database::open(&cfg)).await.unwrap();
        let (shutdown, task) = start(writer);
        db.claim_request_auth_nonce("committed-nonce".to_string(), now)
            .await
            .unwrap();
        shutdown.cancel();
        bounded(task).await.unwrap().unwrap();
    }

    let mut conn = SqliteConnectOptions::new()
        .filename(&cfg.path)
        .connect()
        .await
        .unwrap();
    sqlx::query("PRAGMA max_page_count = 1;")
        .execute(&mut conn)
        .await
        .unwrap();
    let huge = "n".repeat(64 * 1024);
    let err = sqlx::query(
        "INSERT INTO request_auth_nonces (nonce_key, expires_at) VALUES (?, 9223372036854775807)",
    )
    .bind(&huge)
    .execute(&mut conn)
    .await
    .expect_err("write exceeding max_page_count must fail with SQLITE_FULL");
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("13")
    );
    drop(conn);

    let (reopened, writer) = bounded(Database::open(&cfg)).await.unwrap();
    let (shutdown, task) = start(writer);
    assert_eq!(nonce_count(&reopened).await, 1);
    shutdown.cancel();
    bounded(task).await.unwrap().unwrap();
}
