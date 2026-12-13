use crate::operations::session_context::ProcessedCommand;
use crate::operations::{context_aware_session::ContextAwareSession, SessionContext};
use dashmap::DashMap;
use keymeld_core::{
    protocol::{Command, EnclaveError, SessionError},
    SessionId,
};
use std::sync::{Arc, RwLock};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::sleep,
};
use tracing::{debug, error, info, instrument::WithSubscriber};

pub struct Task {
    pub command: Command,
    pub response_tx: oneshot::Sender<Result<(), EnclaveError>>,
}

pub struct Queue {
    /// Map of session ID to session task handle
    session_tasks: Arc<RwLock<BTreeMap<SessionId, Handle>>>,
    /// Sessions from operator
    sessions: Arc<DashMap<SessionId, ContextAwareSession>>,
}

#[derive(Debug)]
pub struct Handle {
    /// Channel to send commands to the session task
    command_tx: mpsc::UnboundedSender<Task>,
    /// Task handle for cleanup
    task_handle: tokio::task::JoinHandle<()>,
}

impl Queue {
    /// Create a new queue
    pub fn new(sessions: Arc<DashMap<SessionId, ContextAwareSession>>) -> Self {
        Self {
            session_tasks: Arc::new(RwLock::new(BTreeMap::new())),
            sessions,
        }
    }

    /// Process a command for a specific session
    pub async fn process_command(
        &self,
        session_id: SessionId,
        command: Command,
    ) -> Result<(), EnclaveError> {
        let command_tx = self.get_or_create_session_task(session_id.clone()).await?;

        let (response_tx, response_rx) = oneshot::channel();
        let task = Task {
            command,
            response_tx,
        };

        command_tx.send(task).map_err(|_| {
            EnclaveError::Session(SessionError::ProcessingFailed(
                "Session task channel closed".to_string(),
            ))
        })?;

        response_rx.await.map_err(|_| {
            EnclaveError::Session(SessionError::ProcessingFailed(
                "Failed to receive response from session task".to_string(),
            ))
        })?
    }

    async fn get_or_create_session_task(
        &self,
        session_id: SessionId,
    ) -> Result<mpsc::UnboundedSender<Task>, EnclaveError> {
        {
            let tasks = self.session_tasks.read().unwrap();
            if let Some(handle) = tasks.get(&session_id) {
                if !handle.task_handle.is_finished() {
                    return Ok(handle.command_tx.clone());
                }
            }
        }

        self.create_session_task(session_id).await
    }

    async fn create_session_task(
        &self,
        session_id: SessionId,
    ) -> Result<mpsc::UnboundedSender<Task>, EnclaveError> {
        // Verify session exists
        if !self.sessions.contains_key(&session_id) {
            return Err(EnclaveError::Session(SessionError::NotFound(session_id)));
        }

        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let sessions = self.sessions.clone();
        let session_id_clone = session_id.clone();

        // Enclave console output is visible to the host. Native commands and
        // their detailed errors must never reach the process-wide subscriber.
        // Apply the filter to the spawned future, since caller task context is
        // not inherited by tokio::spawn.
        let task_handle = tokio::spawn(
            async move {
                let mut command_rx: mpsc::UnboundedReceiver<Task> = command_rx;
                info!("Session task started for session {}", session_id_clone);

                while let Some(task) = command_rx.recv().await {
                    debug!(
                        "Session {} processing command: {}",
                        session_id_clone, task.command.command
                    );

                    let result =
                        Self::process_session_command(&sessions, &session_id_clone, task.command)
                            .await;

                    if let Err(e) = &result {
                        error!(
                            "Session {} failed to process command: {}",
                            session_id_clone, e
                        );
                    }

                    // Send response back (ignore if receiver dropped)
                    let _ = task.response_tx.send(result);
                }

                info!("Session task ended for session {}", session_id_clone);
            }
            .with_subscriber(tracing::subscriber::NoSubscriber::default()),
        );

        let handle = Handle {
            command_tx: command_tx.clone(),
            task_handle,
        };

        // Store the handle
        {
            let mut tasks = self.session_tasks.write().unwrap();
            tasks.insert(session_id, handle);
        }

        // Return just the sender for the caller
        Ok(command_tx)
    }

    /// Process a command for a session - this is where the actual state machine processing happens
    /// Each session owns its context and processes commands independently
    async fn process_session_command(
        sessions: &DashMap<SessionId, ContextAwareSession>,
        session_id: &SessionId,
        command: Command,
    ) -> Result<(), EnclaveError> {
        debug!(
            "Processing command for session {}: {}",
            session_id, command.command
        );

        let mut processing_result: Option<Result<(), EnclaveError>> = None;
        // Hash before alter(): its closure holds the shard's write lock. Keep no payload copy.
        let processed = ProcessedCommand::new(command.command_id, &command.command)?;

        // Use alter() for atomic state processing with owned context
        sessions.alter(session_id, |_key, mut current_session| {
            debug!(
                "Session {} current state: {}, processing command",
                current_session.session_id(),
                current_session
            );

            // A rejected late registration must not turn a completed keygen into
            // Failed. Validate before dispatch consumes the state, and before
            // command history could treat a repeated registration as success.
            if let Err(error) = current_session.validate_command(&command.command) {
                processing_result = Some(Err(error));
                return current_session;
            }

            // Check command idempotency using the proper MuSig rules
            // - Once-only stages: compare inputs with the completed stage (don't run it twice)
            // - Repeatable commands: Check command_id (don't process exact same command twice)
            // Dispatch relies on this: it neither checks nor records commands again.
            let command_history = match &current_session.session_context {
                SessionContext::Keygen(ctx) => &ctx.command_history,
                SessionContext::Signing(ctx) => &ctx.command_history,
            };

            match current_session
                .session_context
                .check_command_idempotency(&processed)
            {
                Ok(true) => {
                    debug!(
                        "Command kind {} already processed for session {} - skipping",
                        command.command, session_id
                    );
                    processing_result = Some(Ok(()));
                    return current_session;
                }
                Ok(false) => {
                    for processed_cmd in command_history {
                        if processed_cmd.command_id == command.command_id {
                            debug!(
                                "Command {} already processed for session {} - skipping",
                                command.command_id, session_id
                            );
                            processing_result = Some(Ok(()));
                            return current_session;
                        }
                    }
                }
                Err(e) => {
                    error!(
                        "Failed to check command idempotency for session {}: {}",
                        session_id, e
                    );
                    processing_result = Some(Err(e));
                    return current_session;
                }
            }

            // A refused registration must not fail a session whose participants are still
            // registering: for a pool that never filled, they are what its refunds need.
            // Check the whole batch now that exact retries have been skipped.
            if let Err(error) = current_session.check_registration_batch(&command.command) {
                processing_result = Some(Err(error));
                return current_session;
            }

            // Process the inner EnclaveCommand using the session's owned context
            match current_session.process(&command.command) {
                Ok(()) => {
                    debug!(
                        "Processed session {}, new state: {}",
                        current_session.session_id(),
                        current_session
                    );

                    current_session
                        .session_context
                        .add_processed_command(processed);

                    if let Err(e) = current_session.check_for_failure() {
                        info!(
                            "Session {} is in failed state, storing it anyway",
                            current_session.session_id()
                        );
                        processing_result = Some(Err(e));
                    } else {
                        processing_result = Some(Ok(()));
                    }

                    current_session
                }
                Err(e) => {
                    error!(
                        "Failed to process command for session {}: {}",
                        current_session.session_id(),
                        e
                    );

                    let failed_session = current_session.create_failed_from_error(e.clone());
                    processing_result = Some(Err(e));
                    failed_session
                }
            }
        });

        processing_result.unwrap_or_else(|| {
            Err(EnclaveError::Session(SessionError::NotFound(
                session_id.clone(),
            )))
        })
    }

    pub fn cleanup_finished_tasks(&self) {
        let mut to_remove = Vec::new();

        {
            let tasks = self.session_tasks.read().unwrap();
            for (session_id, handle) in tasks.iter() {
                if handle.task_handle.is_finished() {
                    to_remove.push(session_id.clone());
                }
            }
        }

        if !to_remove.is_empty() {
            let mut tasks = self.session_tasks.write().unwrap();
            for session_id in to_remove {
                debug!("Cleaning up finished session task");
                tasks.remove(&session_id);
            }
        }
    }

    /// Drop the task of a session that was removed. Its channel closes, which ends the task.
    pub fn forget_session(&self, session_id: &SessionId) {
        self.session_tasks.write().unwrap().remove(session_id);
    }

    pub fn active_task_count(&self) -> usize {
        self.session_tasks.read().unwrap().len()
    }

    pub fn has_active_task(&self, session_id: &SessionId) -> bool {
        let tasks = self.session_tasks.read().unwrap();
        if let Some(handle) = tasks.get(session_id) {
            !handle.task_handle.is_finished()
        } else {
            false
        }
    }

    pub async fn shutdown(&self) {
        let task_count = self.active_task_count();
        info!("Shutting down queue with {} active tasks", task_count);

        if task_count > 0 {
            info!("Waiting for {} session tasks to finish", task_count);
            sleep(Duration::from_secs(1)).await;
        }

        // Clear all tasks
        {
            let mut tasks = self.session_tasks.write().unwrap();
            tasks.clear();
        }

        info!("Queue shutdown complete");
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // Abort all remaining tasks
        let tasks = self.session_tasks.read().unwrap();
        for handle in tasks.values() {
            handle.task_handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use keymeld_core::{
        protocol::{EnclaveCommand, KeygenCommand, MusigCommand},
        EnclaveId,
    };

    use crate::operations::{
        context::EnclaveSharedContext,
        session_context::SessionContext,
        states::{KeygenStatus, OperatorStatus},
        KeygenInitialized,
    };
    use std::sync::Arc;

    use super::*;

    fn init_test() {
        let _ = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
    }

    #[tokio::test]
    async fn test_queue_creation() {
        let sessions = Arc::new(DashMap::new());
        let queue = Queue::new(sessions);
        assert_eq!(queue.active_task_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_session_task_lifecycle() {
        init_test();
        let sessions = Arc::new(DashMap::new());
        let session_id = SessionId::new_v7();

        // Create test enclave context
        let enclave_context = Arc::new(std::sync::RwLock::new(EnclaveSharedContext::new(
            EnclaveId::new(1),
            vec![1, 2, 3],
            vec![4, 5, 6],
            None,
            keymeld_core::managed_socket::config::TimeoutConfig::default(),
        )));

        // Create test session context
        let session_context = SessionContext::new_keygen(session_id.clone());

        // Create context-aware session
        let context_aware_session = ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Initialized(KeygenInitialized::new(
                session_id.clone(),
            ))),
            session_context,
            enclave_context,
        );

        // Add the context-aware session
        sessions.insert(session_id.clone(), context_aware_session);

        let queue = Queue::new(sessions);

        // Initially no tasks
        assert_eq!(queue.active_task_count(), 0);
        assert!(!queue.has_active_task(&session_id));

        // This should create a task and process it with a valid session-level command
        // Use InitKeygenSession which is valid for Initialized state
        let mut authorization_manifest = crate::operations::registration::tests::fixture()
            .manifest
            .manifest;
        authorization_manifest.keygen_session_id = session_id.clone();
        let authorization_manifest = keymeld_core::authorization::SignedSessionManifest::sign(
            authorization_manifest,
            &[11; 32],
        )
        .unwrap();
        let init_cmd = keymeld_core::protocol::InitKeygenSessionCommand {
            recipient_authorization: Box::new(
                keymeld_core::authorization::EnclaveRecipientAuthorization::sign(
                    &authorization_manifest,
                    authorization_manifest
                        .manifest
                        .participant_verifiers
                        .keys()
                        .map(|id| (id.clone(), EnclaveId::new(1)))
                        .collect(),
                    std::collections::BTreeMap::from([(
                        EnclaveId::new(1),
                        keymeld_core::crypto::SecureCrypto::generate_enclave_keypair()
                            .unwrap()
                            .1
                            .serialize()
                            .to_vec(),
                    )]),
                    &[11; 32],
                )
                .unwrap(),
            ),
            keygen_session_id: session_id.clone(),
            authorization_manifest: Box::new(authorization_manifest.clone()),
            coordinator_user_id: None,
            coordinator_encrypted_private_key: None,
            encrypted_session_secret: None,
            timeout_secs: 300,
            enclave_public_keys: vec![],
            expected_participant_count: 1,
            expected_participants: authorization_manifest
                .manifest
                .participant_verifiers
                .keys()
                .cloned()
                .collect(),
            encrypted_taproot_tweak: authorization_manifest
                .manifest
                .encrypted_taproot_tweak
                .clone(),
            subset_definitions: vec![],
        };
        let _result = queue
            .process_command(
                session_id.clone(),
                Command::new(EnclaveCommand::Musig(MusigCommand::Keygen(
                    KeygenCommand::InitSession(init_cmd),
                ))),
            )
            .await;

        // After process_command returns, the task has been created and is now waiting for more commands
        // The task handle remains alive in the queue
        assert_eq!(queue.active_task_count(), 1);
        assert!(queue.has_active_task(&session_id));

        // A removed session takes its task with it
        queue.forget_session(&session_id);
        assert_eq!(queue.active_task_count(), 0);
        assert!(!queue.has_active_task(&session_id));
    }

    #[tokio::test]
    async fn test_cleanup_finished_tasks() {
        let sessions = Arc::new(DashMap::new());
        let queue = Queue::new(sessions);

        // Initially no tasks
        assert_eq!(queue.active_task_count(), 0);

        // Cleanup should not panic on empty queue
        queue.cleanup_finished_tasks();
        assert_eq!(queue.active_task_count(), 0);
    }

    #[tokio::test]
    async fn test_dashmap_btreemap_integration() {
        let sessions = Arc::new(DashMap::new());
        let session_id = SessionId::new_v7();

        // Create shared enclave context
        let enclave_context = Arc::new(std::sync::RwLock::new(EnclaveSharedContext::new(
            EnclaveId::new(1),
            vec![1, 2, 3],
            vec![4, 5, 6],
            None,
            keymeld_core::managed_socket::config::TimeoutConfig::default(),
        )));

        // Add session to DashMap (simulates operator adding session)
        let session_context_1 = SessionContext::new_keygen(session_id.clone());
        let context_aware_session_1 = ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Initialized(KeygenInitialized::new(
                session_id.clone(),
            ))),
            session_context_1,
            enclave_context.clone(),
        );
        sessions.insert(session_id.clone(), context_aware_session_1);

        // Verify concurrent access to different sessions works
        let session_id_2 = SessionId::new_v7();
        let session_context_2 = SessionContext::new_keygen(session_id_2.clone());
        let context_aware_session_2 = ContextAwareSession::new(
            OperatorStatus::Keygen(KeygenStatus::Initialized(KeygenInitialized::new(
                session_id_2.clone(),
            ))),
            session_context_2,
            enclave_context.clone(),
        );
        sessions.insert(session_id_2.clone(), context_aware_session_2);

        let queue = Queue::new(sessions.clone());

        // Both sessions should be accessible
        assert!(sessions.contains_key(&session_id));
        assert!(sessions.contains_key(&session_id_2));
        assert_eq!(sessions.len(), 2);

        // Task management should use BTreeMap internally
        assert_eq!(queue.active_task_count(), 0);
        assert!(!queue.has_active_task(&session_id));
    }

    #[tokio::test]
    async fn test_get_or_create_cleanup_and_drop_abort() {
        init_test();
        let sessions = Arc::new(DashMap::new());
        let session_id = SessionId::new_v7();
        let enclave_context = Arc::new(std::sync::RwLock::new(EnclaveSharedContext::new(
            EnclaveId::new(1),
            vec![1, 2, 3],
            vec![4, 5, 6],
            None,
            keymeld_core::managed_socket::config::TimeoutConfig::default(),
        )));
        sessions.insert(
            session_id.clone(),
            ContextAwareSession::new(
                OperatorStatus::Keygen(KeygenStatus::Initialized(KeygenInitialized::new(
                    session_id.clone(),
                ))),
                SessionContext::new_keygen(session_id.clone()),
                enclave_context,
            ),
        );

        let queue = Queue::new(sessions);

        // Insert a finished handle with a closed channel; get_or_create_session_task must
        // replace it with a fresh live task, then reuse that live task on the second call.
        let (dead_tx, dead_rx) = mpsc::unbounded_channel();
        drop(dead_rx);
        let finished_handle = tokio::spawn(async {});
        while !finished_handle.is_finished() {
            tokio::task::yield_now().await;
        }
        queue.session_tasks.write().unwrap().insert(
            session_id.clone(),
            Handle {
                command_tx: dead_tx,
                task_handle: finished_handle,
            },
        );
        let tx1 = queue
            .get_or_create_session_task(session_id.clone())
            .await
            .unwrap();
        assert!(!tx1.is_closed());
        let tx2 = queue
            .get_or_create_session_task(session_id.clone())
            .await
            .unwrap();
        assert!(tx1.same_channel(&tx2));

        // cleanup_finished_tasks removes finished entries and retains running ones.
        let done_id = SessionId::new_v7();
        let (done_tx, _done_rx) = mpsc::unbounded_channel();
        let done_handle = tokio::spawn(async {});
        while !done_handle.is_finished() {
            tokio::task::yield_now().await;
        }
        queue.session_tasks.write().unwrap().insert(
            done_id.clone(),
            Handle {
                command_tx: done_tx,
                task_handle: done_handle,
            },
        );
        assert_eq!(queue.active_task_count(), 2);
        queue.cleanup_finished_tasks();
        assert_eq!(queue.active_task_count(), 1);
        assert!(queue.has_active_task(&session_id));
        assert!(!queue.has_active_task(&done_id));

        // Drop must abort remaining tasks.
        let (abort_tx, abort_rx) = oneshot::channel::<()>();
        let pending_id = SessionId::new_v7();
        let (p_tx, _p_rx) = mpsc::unbounded_channel();
        let pending_handle = tokio::spawn(async move {
            let _guard = abort_tx;
            std::future::pending::<()>().await;
        });
        queue.session_tasks.write().unwrap().insert(
            pending_id,
            Handle {
                command_tx: p_tx,
                task_handle: pending_handle,
            },
        );
        drop(queue);
        let aborted = tokio::time::timeout(Duration::from_secs(1), abort_rx)
            .await
            .expect("dropping Queue must abort pending session tasks");
        assert!(aborted.is_err());
    }

    #[tokio::test]
    async fn test_shutdown_clears_tasks_and_waits_only_when_non_empty() {
        let sessions = Arc::new(DashMap::new());
        let queue = Queue::new(sessions);

        let t0 = tokio::time::Instant::now();
        queue.shutdown().await;
        assert!(t0.elapsed() < Duration::from_millis(500));
        assert_eq!(queue.active_task_count(), 0);

        let (tx, _rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(std::future::pending::<()>());
        queue.session_tasks.write().unwrap().insert(
            SessionId::new_v7(),
            Handle {
                command_tx: tx,
                task_handle: handle,
            },
        );
        assert_eq!(queue.active_task_count(), 1);
        let t1 = tokio::time::Instant::now();
        queue.shutdown().await;
        assert!(t1.elapsed() >= Duration::from_secs(1));
        assert_eq!(queue.active_task_count(), 0);
    }
}
