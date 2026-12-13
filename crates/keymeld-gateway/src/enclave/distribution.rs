use crate::{
    identifiers::{EnclaveId, SessionId, UserId},
    KeyMeldError,
};
use dashmap::{mapref::entry::Entry, DashMap};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use std::{
    collections::{hash_map::DefaultHasher, BTreeMap},
    hash::{Hash, Hasher},
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAssignment {
    pub session_id: SessionId,
    pub coordinator_user_id: UserId,
    pub coordinator_enclave: EnclaveId,
    pub user_enclave_assignments: BTreeMap<UserId, EnclaveId>,
    pub created_at: u64,
}

impl SessionAssignment {
    pub fn get_user_enclave(&self, user_id: &UserId) -> Option<EnclaveId> {
        self.user_enclave_assignments.get(user_id).copied()
    }

    pub fn get_all_assigned_enclaves(&self) -> Vec<EnclaveId> {
        let mut enclaves = vec![self.coordinator_enclave];
        enclaves.extend(self.user_enclave_assignments.values().copied());
        enclaves.sort();
        enclaves.dedup();
        enclaves
    }
}

#[derive(Debug)]
pub struct EnclaveAssignmentManager {
    available_enclaves: Vec<EnclaveId>,
    session_assignments: DashMap<SessionId, SessionAssignment>,
    enclave_loads: DashMap<EnclaveId, AtomicU32>,
}

impl EnclaveAssignmentManager {
    pub fn new(mut available_enclaves: Vec<EnclaveId>) -> Self {
        // Reserved sessions can reconstruct their assignment after restart.
        available_enclaves.sort();
        let enclave_loads = DashMap::new();
        for &enclave_id in &available_enclaves {
            enclave_loads.insert(enclave_id, AtomicU32::new(0));
        }

        Self {
            available_enclaves,
            session_assignments: DashMap::new(),
            enclave_loads,
        }
    }

    pub fn assign_enclaves_for_session_with_distributed_coordinator(
        &self,
        session_id: SessionId,
        user_ids: &[UserId],
        coordinator_user_id: &UserId,
    ) -> Result<SessionAssignment, KeyMeldError> {
        let assignment = self.plan_enclaves_for_session_with_distributed_coordinator(
            session_id,
            user_ids,
            coordinator_user_id,
        )?;
        self.publish_assignment(assignment)
    }

    pub fn plan_enclaves_for_session_with_distributed_coordinator(
        &self,
        session_id: SessionId,
        user_ids: &[UserId],
        coordinator_user_id: &UserId,
    ) -> Result<SessionAssignment, KeyMeldError> {
        if user_ids.is_empty() {
            return Err(KeyMeldError::InvalidConfiguration(
                "Session must have at least one user".to_string(),
            ));
        }

        if self.available_enclaves.is_empty() {
            return Err(KeyMeldError::InvalidConfiguration(
                "No available enclaves".to_string(),
            ));
        }

        if !user_ids.contains(coordinator_user_id) {
            return Err(KeyMeldError::InvalidConfiguration(format!(
                "Coordinator user {coordinator_user_id} not found in expected participants"
            )));
        }

        // Distribute coordinator assignment based on session ID hash
        let session_hash = {
            let mut hasher = DefaultHasher::new();
            session_id.hash(&mut hasher);
            hasher.finish()
        };

        let coordinator_enclave =
            self.available_enclaves[(session_hash as usize) % self.available_enclaves.len()];

        info!(
            "Distributed coordinator assignment: session {} assigned to enclave {} (hash-based distribution)",
            session_id, coordinator_enclave.as_u32()
        );

        // Use existing logic with the distributed coordinator
        self.plan_enclaves_for_session_with_coordinator(
            session_id,
            user_ids,
            coordinator_user_id,
            coordinator_enclave,
        )
    }

    pub fn assign_enclaves_for_session_with_coordinator(
        &self,
        session_id: SessionId,
        user_ids: &[UserId],
        coordinator_user_id: &UserId,
        coordinator_enclave: EnclaveId,
    ) -> Result<SessionAssignment, KeyMeldError> {
        let assignment = self.plan_enclaves_for_session_with_coordinator(
            session_id,
            user_ids,
            coordinator_user_id,
            coordinator_enclave,
        )?;
        self.publish_assignment(assignment)
    }

    pub fn plan_enclaves_for_session_with_coordinator(
        &self,
        session_id: SessionId,
        user_ids: &[UserId],
        coordinator_user_id: &UserId,
        coordinator_enclave: EnclaveId,
    ) -> Result<SessionAssignment, KeyMeldError> {
        if user_ids.is_empty() {
            return Err(KeyMeldError::InvalidConfiguration(
                "Session must have at least one user".to_string(),
            ));
        }

        if user_ids.len() < 2 {
            return Err(KeyMeldError::InvalidConfiguration(
                "MuSig2 requires at least 2 participants. Single-user sessions are not supported."
                    .to_string(),
            ));
        }

        if !self.available_enclaves.contains(&coordinator_enclave) {
            return Err(KeyMeldError::InvalidConfiguration(format!(
                "Coordinator enclave {} is not available",
                coordinator_enclave.as_u32()
            )));
        }

        if !user_ids.contains(coordinator_user_id) {
            return Err(KeyMeldError::InvalidConfiguration(format!(
                "Coordinator user {coordinator_user_id} not found in expected participants"
            )));
        }

        let mut user_assignments = BTreeMap::new();

        user_assignments.insert(coordinator_user_id.clone(), coordinator_enclave);

        // Use the configured topology. A single enclave can hold multiple
        // participants; their registration and signing authorities stay separate.
        let remaining_participants: Vec<_> = user_ids
            .iter()
            .filter(|&uid| uid != coordinator_user_id)
            .cloned()
            .collect();

        if user_ids.len() > 1 {
            // Spread keys across multiple enclaves when the deployment has them.
            let mut used_enclaves = std::collections::HashSet::new();
            used_enclaves.insert(coordinator_enclave);

            for (i, user_id) in remaining_participants.iter().enumerate() {
                let enclave_index = i % self.available_enclaves.len();
                let assigned_enclave = self.available_enclaves[enclave_index];
                user_assignments.insert(user_id.clone(), assigned_enclave);
                used_enclaves.insert(assigned_enclave);
            }

            if used_enclaves.len() < 2 && self.available_enclaves.len() > 1 {
                // Force the first non-coordinator participant to a different enclave
                if let Some(first_participant) = remaining_participants.first() {
                    let different_enclave = self
                        .available_enclaves
                        .iter()
                        .find(|&&enclave| enclave != coordinator_enclave)
                        .copied()
                        .ok_or(KeyMeldError::InvalidConfiguration(
                            "Cannot find different enclave for key distribution".to_string(),
                        ))?;

                    user_assignments.insert(first_participant.clone(), different_enclave);
                }
            }
        } else {
            // Single user session is invalid - MuSig2 requires multiple participants
            return Err(KeyMeldError::InvalidConfiguration(
                "MuSig2 requires at least 2 participants. Single-user sessions are not supported."
                    .to_string(),
            ));
        }

        let assignment = SessionAssignment {
            session_id: session_id.clone(),
            coordinator_user_id: (*coordinator_user_id).clone(),
            coordinator_enclave,
            user_enclave_assignments: user_assignments,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };

        // A multi-enclave deployment must still distribute its participants.
        let all_assigned_enclaves = assignment.get_all_assigned_enclaves();
        if all_assigned_enclaves.len() < 2 && self.available_enclaves.len() > 1 {
            return Err(KeyMeldError::InvalidConfiguration(format!(
                "Security violation: All {} participants assigned to single enclave {}. Keys must be distributed across multiple enclaves.",
                user_ids.len(),
                all_assigned_enclaves[0].as_u32()
            )));
        }

        info!(
            "Assigned session {} with specified coordinator: {}, user enclaves: {:?}, distributed across {} enclaves",
            session_id,
            coordinator_enclave.as_u32(),
            assignment
                .user_enclave_assignments
                .values()
                .collect::<Vec<_>>(),
            all_assigned_enclaves.len()
        );

        debug!(
            "Session assignment details for {}: coordinator user {} -> enclave {}, participants: {:?}",
            session_id,
            coordinator_user_id,
            coordinator_enclave.as_u32(),
            assignment.user_enclave_assignments
        );

        Ok(assignment)
    }

    /// Publish only an assignment whose reservation or roster was persisted.
    /// Repeated publication is harmless; a different authority cannot replace it.
    pub fn publish_assignment(
        &self,
        assignment: SessionAssignment,
    ) -> Result<SessionAssignment, KeyMeldError> {
        match self
            .session_assignments
            .entry(assignment.session_id.clone())
        {
            Entry::Occupied(entry) => {
                let current = entry.get();
                if current.coordinator_user_id != assignment.coordinator_user_id
                    || current.coordinator_enclave != assignment.coordinator_enclave
                    || current.user_enclave_assignments != assignment.user_enclave_assignments
                {
                    return Err(KeyMeldError::InvalidConfiguration(
                        "Session assignment differs from its persisted authority".to_string(),
                    ));
                }
                Ok(current.clone())
            }
            Entry::Vacant(entry) => {
                for enclave_id in assignment.user_enclave_assignments.values() {
                    if let Some(load) = self.enclave_loads.get(enclave_id) {
                        load.fetch_add(1, Ordering::Relaxed);
                    }
                }
                entry.insert(assignment.clone());
                Ok(assignment)
            }
        }
    }

    pub fn get_session_assignment(&self, session_id: &SessionId) -> Option<SessionAssignment> {
        self.session_assignments.get(session_id).map(|r| r.clone())
    }

    pub fn copy_session_assignment_for_signing(
        &self,
        keygen_session_id: &SessionId,
        signing_session_id: SessionId,
    ) -> Result<SessionAssignment, KeyMeldError> {
        // Check if already exists first (without holding any locks during the keygen lookup)
        if let Some(existing) = self.session_assignments.get(&signing_session_id) {
            debug!(
                "Signing session {} already has assignment, returning existing",
                signing_session_id
            );
            return Ok(existing.clone());
        }

        // Get keygen assignment BEFORE acquiring the entry lock to avoid deadlock
        // when keygen and signing session IDs hash to the same DashMap shard
        let keygen_assignment = self.session_assignments.get(keygen_session_id).ok_or(
            KeyMeldError::InvalidConfiguration(format!(
                "Keygen session assignment not found: {keygen_session_id}"
            )),
        )?;

        let signing_assignment = SessionAssignment {
            session_id: signing_session_id.clone(),
            coordinator_user_id: keygen_assignment.coordinator_user_id.clone(),
            coordinator_enclave: keygen_assignment.coordinator_enclave,
            user_enclave_assignments: keygen_assignment.user_enclave_assignments.clone(),
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };

        // Drop the keygen_assignment reference before acquiring entry lock
        drop(keygen_assignment);

        info!(
            "Copied session assignment from keygen {} to signing {} - coordinator: {}, user enclaves: {:?}",
            keygen_session_id,
            signing_session_id,
            signing_assignment.coordinator_enclave.as_u32(),
            signing_assignment
                .user_enclave_assignments
                .values()
                .collect::<Vec<_>>()
        );

        // Now safe to insert - no other DashMap refs held
        match self.session_assignments.entry(signing_session_id) {
            Entry::Occupied(entry) => {
                // Race condition: another thread inserted while we were preparing
                Ok(entry.get().clone())
            }
            Entry::Vacant(entry) => {
                entry.insert(signing_assignment.clone());
                Ok(signing_assignment)
            }
        }
    }

    pub fn remove_session(&self, session_id: &SessionId) -> Option<SessionAssignment> {
        match self.session_assignments.entry(session_id.clone()) {
            Entry::Occupied(entry) => {
                let (_, assignment) = entry.remove_entry();

                if let Some(load) = self.enclave_loads.get(&assignment.coordinator_enclave) {
                    load.fetch_sub(1, Ordering::Relaxed);
                }

                for enclave_id in assignment.user_enclave_assignments.values() {
                    if let Some(load) = self.enclave_loads.get(enclave_id) {
                        load.fetch_sub(1, Ordering::Relaxed);
                    }
                }

                info!("Removed session assignment for {}", session_id);
                Some(assignment)
            }
            Entry::Vacant(_) => None,
        }
    }

    pub fn get_load_distribution(&self) -> BTreeMap<EnclaveId, u32> {
        self.enclave_loads
            .iter()
            .map(|entry| (*entry.key(), entry.value().load(Ordering::Relaxed)))
            .collect()
    }

    pub fn restore_assignment(&self, assignment: SessionAssignment) {
        match self
            .session_assignments
            .entry(assignment.session_id.clone())
        {
            Entry::Occupied(mut entry) => {
                entry.insert(assignment);
            }
            Entry::Vacant(entry) => {
                entry.insert(assignment);
            }
        }
    }

    pub fn get_all_assignments(&self) -> BTreeMap<SessionId, SessionAssignment> {
        self.session_assignments
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect()
    }

    pub fn is_coordinator_for_any_session(&self, enclave_id: &EnclaveId) -> bool {
        self.session_assignments
            .iter()
            .any(|entry| entry.value().coordinator_enclave == *enclave_id)
    }

    pub fn get_coordinator_sessions(&self, enclave_id: &EnclaveId) -> Vec<SessionId> {
        self.session_assignments
            .iter()
            .filter(|entry| entry.value().coordinator_enclave == *enclave_id)
            .map(|entry| entry.value().session_id.clone())
            .collect()
    }

    pub fn get_user_sessions(&self, enclave_id: &EnclaveId) -> Vec<SessionId> {
        self.session_assignments
            .iter()
            .filter(|entry| {
                entry
                    .value()
                    .user_enclave_assignments
                    .values()
                    .any(|&assigned_enclave| assigned_enclave == *enclave_id)
            })
            .map(|entry| entry.value().session_id.clone())
            .collect()
    }

    pub fn restore_session_assignment(&self, assignment: SessionAssignment) {
        match self
            .session_assignments
            .entry(assignment.session_id.clone())
        {
            Entry::Occupied(mut entry) => {
                entry.insert(assignment);
            }
            Entry::Vacant(entry) => {
                entry.insert(assignment);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_enclave_supports_multiple_participants_and_signing_assignment() {
        let enclave = EnclaveId::from(7);
        let manager = EnclaveAssignmentManager::new(vec![enclave]);
        let participants = vec![UserId::new_v7(), UserId::new_v7(), UserId::new_v7()];
        let keygen_id = SessionId::new_v7();
        let assignment = manager
            .assign_enclaves_for_session_with_distributed_coordinator(
                keygen_id.clone(),
                &participants,
                &participants[0],
            )
            .unwrap();
        assert_eq!(assignment.get_all_assigned_enclaves(), vec![enclave]);
        assert_eq!(
            assignment.user_enclave_assignments.len(),
            participants.len()
        );
        for participant in &participants {
            assert_eq!(assignment.get_user_enclave(participant), Some(enclave));
        }
        let signing = manager
            .copy_session_assignment_for_signing(&keygen_id, SessionId::new_v7())
            .unwrap();
        assert_eq!(
            signing.user_enclave_assignments,
            assignment.user_enclave_assignments
        );
    }

    #[test]
    fn multiple_enclaves_keep_two_participants_separate() {
        let enclaves = vec![EnclaveId::from(0), EnclaveId::from(1)];
        let manager = EnclaveAssignmentManager::new(enclaves.clone());
        let participants = vec![UserId::new_v7(), UserId::new_v7()];
        let session_id = SessionId::new_v7();
        let assignment = manager
            .assign_enclaves_for_session_with_coordinator(
                session_id.clone(),
                &participants,
                &participants[0],
                enclaves[0],
            )
            .unwrap();
        assert_eq!(assignment.get_all_assigned_enclaves(), enclaves);
        assert_ne!(
            assignment.get_user_enclave(&participants[0]),
            assignment.get_user_enclave(&participants[1])
        );
    }

    #[test]
    fn publish_assignment_rejects_authority_conflict_and_allows_idempotent_retry() {
        let enclaves = vec![EnclaveId::from(0), EnclaveId::from(1)];
        let manager = EnclaveAssignmentManager::new(enclaves.clone());
        let u0 = UserId::new_v7();
        let u1 = UserId::new_v7();
        let session_id = SessionId::new_v7();

        let original = manager
            .assign_enclaves_for_session_with_coordinator(
                session_id.clone(),
                &[u0.clone(), u1.clone()],
                &u0,
                enclaves[0],
            )
            .unwrap();

        // Exact retry is harmless and does not double-count load.
        let loads_before = manager.get_load_distribution();
        let repeated = manager.publish_assignment(original.clone()).unwrap();
        assert_eq!(repeated.coordinator_enclave, original.coordinator_enclave);
        assert_eq!(manager.get_load_distribution(), loads_before);

        // Changing coordinator_enclave for an existing session fails with authority conflict.
        let mut swapped_coord = original.clone();
        swapped_coord.coordinator_enclave = enclaves[1];
        let err = manager
            .publish_assignment(swapped_coord)
            .unwrap_err()
            .to_string();
        assert!(err.contains("persisted authority"), "{err}");

        // Changing participant mapping for an existing session also fails.
        let mut swapped_users = original.clone();
        swapped_users
            .user_enclave_assignments
            .insert(u1, enclaves[0]);
        let err = manager
            .publish_assignment(swapped_users)
            .unwrap_err()
            .to_string();
        assert!(err.contains("persisted authority"), "{err}");
    }

    #[test]
    fn remove_session_releases_non_coordinator_load_and_is_idempotent_on_missing_session() {
        let enclaves = vec![EnclaveId::from(0), EnclaveId::from(1)];
        let manager = EnclaveAssignmentManager::new(enclaves.clone());
        let u0 = UserId::new_v7();
        let u1 = UserId::new_v7();
        let session_id = SessionId::new_v7();

        assert!(manager.remove_session(&session_id).is_none());

        let assignment = manager
            .assign_enclaves_for_session_with_coordinator(
                session_id.clone(),
                &[u0.clone(), u1],
                &u0,
                enclaves[0],
            )
            .unwrap();
        let loads = manager.get_load_distribution();
        assert_eq!(loads[&enclaves[0]], 1);
        assert_eq!(loads[&enclaves[1]], 1);

        let removed = manager.remove_session(&session_id).unwrap();
        assert_eq!(removed.session_id, assignment.session_id);
        assert!(manager.get_session_assignment(&session_id).is_none());
        let after_remove = manager.get_load_distribution();
        assert_eq!(after_remove[&enclaves[1]], 0);

        // Second remove is a no-op and does not mutate enclave loads further.
        assert!(manager.remove_session(&session_id).is_none());
        assert_eq!(manager.get_load_distribution(), after_remove);
    }

    #[test]
    fn planner_rejects_fewer_than_two_participants_and_single_enclave_security_violation() {
        let enclaves = vec![EnclaveId::from(0), EnclaveId::from(1)];
        let manager = EnclaveAssignmentManager::new(enclaves.clone());
        let u0 = UserId::new_v7();

        // Empty and single-participant sessions are rejected.
        assert!(manager
            .plan_enclaves_for_session_with_coordinator(SessionId::new_v7(), &[], &u0, enclaves[0],)
            .is_err());
        assert!(manager
            .plan_enclaves_for_session_with_coordinator(
                SessionId::new_v7(),
                std::slice::from_ref(&u0),
                &u0,
                enclaves[0],
            )
            .is_err());

        // Duplicate coordinator user in a multi-enclave deployment collapses all participants
        // onto one enclave and must trigger the <2 enclaves security violation.
        let err = manager
            .plan_enclaves_for_session_with_coordinator(
                SessionId::new_v7(),
                &[u0.clone(), u0.clone()],
                &u0,
                enclaves[0],
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("Security violation"), "{err}");

        // Empty enclave pool is rejected.
        let empty_manager = EnclaveAssignmentManager::new(vec![]);
        assert!(empty_manager
            .plan_enclaves_for_session_with_distributed_coordinator(
                SessionId::new_v7(),
                &[u0.clone(), UserId::new_v7()],
                &u0,
            )
            .is_err());
    }

    #[test]
    fn single_enclave_rejects_single_participant_and_three_enclaves_preserve_round_robin() {
        let e0 = EnclaveId::from(0);
        let e1 = EnclaveId::from(1);
        let e2 = EnclaveId::from(2);
        let u0 = UserId::new_v7();
        let u1 = UserId::new_v7();
        let u2 = UserId::new_v7();

        // Single-enclave manager must still reject a 1-participant session (user_ids.len() > 1).
        let single_enclave_mgr = EnclaveAssignmentManager::new(vec![e0]);
        assert!(single_enclave_mgr
            .plan_enclaves_for_session_with_coordinator(
                SessionId::new_v7(),
                std::slice::from_ref(&u0),
                &u0,
                e0,
            )
            .is_err());

        // With 3 enclaves [e0, e1, e2], coordinator=u0 on e0, remaining=[u1, u2]:
        // round-robin gives u1->e0, u2->e1 -> used_enclaves={e0, e1} (len == 2).
        // Because len == 2 is NOT < 2, u1 must stay on e0 (not overwritten to e1).
        let three_enclave_mgr = EnclaveAssignmentManager::new(vec![e0, e1, e2]);
        let assignment = three_enclave_mgr
            .plan_enclaves_for_session_with_coordinator(
                SessionId::new_v7(),
                &[u0.clone(), u1.clone(), u2.clone()],
                &u0,
                e0,
            )
            .unwrap();
        assert_eq!(assignment.get_user_enclave(&u0), Some(e0));
        assert_eq!(assignment.get_user_enclave(&u1), Some(e0));
        assert_eq!(assignment.get_user_enclave(&u2), Some(e1));
    }

    #[test]
    fn restore_and_query_session_assignments_by_enclave_and_role() {
        let e1 = EnclaveId::from(1);
        let e2 = EnclaveId::from(2);
        let e3 = EnclaveId::from(3);
        let manager = EnclaveAssignmentManager::new(vec![e1, e2, e3]);

        let s1 = SessionId::new_v7();
        let s2 = SessionId::new_v7();
        let u1 = UserId::new_v7();
        let u2 = UserId::new_v7();

        let a1 = SessionAssignment {
            session_id: s1.clone(),
            coordinator_user_id: u1.clone(),
            coordinator_enclave: e1,
            user_enclave_assignments: BTreeMap::from([(u1.clone(), e1), (u2.clone(), e2)]),
            created_at: 100,
        };
        let a2 = SessionAssignment {
            session_id: s2.clone(),
            coordinator_user_id: u2.clone(),
            coordinator_enclave: e2,
            user_enclave_assignments: BTreeMap::from([(u1, e2), (u2, e2)]),
            created_at: 200,
        };

        manager.restore_assignment(a1);
        manager.restore_session_assignment(a2);

        let all = manager.get_all_assignments();
        assert_eq!(all.len(), 2);
        assert!(all.contains_key(&s1));
        assert!(all.contains_key(&s2));

        assert!(manager.is_coordinator_for_any_session(&e1));
        assert!(manager.is_coordinator_for_any_session(&e2));
        assert!(!manager.is_coordinator_for_any_session(&e3));

        assert_eq!(manager.get_coordinator_sessions(&e1), vec![s1.clone()]);
        assert_eq!(manager.get_coordinator_sessions(&e2), vec![s2.clone()]);
        assert!(manager.get_coordinator_sessions(&e3).is_empty());

        assert_eq!(manager.get_user_sessions(&e1), vec![s1.clone()]);
        let mut e2_sessions = manager.get_user_sessions(&e2);
        e2_sessions.sort();
        let mut expected_e2 = vec![s1, s2];
        expected_e2.sort();
        assert_eq!(e2_sessions, expected_e2);
        assert!(manager.get_user_sessions(&e3).is_empty());
    }
}
