#![no_main]

use keymeld_sdk::{
    confidential::PreparedConfidentialCommand, validate_batch_signing_request,
    validate_create_signing_session_request, validate_initialize_keygen_session_request,
    validate_register_keygen_participant_request, validate_reserve_keygen_session_request,
    validate_subset_definitions, CreateSigningSessionRequest, CreateSigningSessionResponse,
    EnclavePublicKeyResponse, ErrorResponse, HealthCheckResponse, ImportUserKeyRequest,
    InitializeKeygenSessionRequest, InitializeKeygenSessionResponse, KeygenSessionStatusResponse,
    ListEnclavesResponse, RegisterKeygenParticipantRequest, RegisterKeygenParticipantResponse,
    ReserveKeySlotRequest, ReserveKeygenSessionRequest, ReserveKeygenSessionResponse,
    SignSingleRequest, SigningBatchItem, SigningReceipt, SigningSessionStatusResponse,
    SingleSigningStatusResponse,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = serde_json::from_slice::<ReserveKeygenSessionRequest>(data) {
        let _ = validate_reserve_keygen_session_request(&req);
        let _ = validate_subset_definitions(&req.subset_definitions, &req.expected_participants);
    }
    let _ = serde_json::from_slice::<ReserveKeygenSessionResponse>(data);

    if let Ok(req) = serde_json::from_slice::<InitializeKeygenSessionRequest>(data) {
        let _ = validate_initialize_keygen_session_request(&req);
    }
    let _ = serde_json::from_slice::<InitializeKeygenSessionResponse>(data);

    if let Ok(req) = serde_json::from_slice::<RegisterKeygenParticipantRequest>(data) {
        let _ = validate_register_keygen_participant_request(&req, "sig");
    }
    let _ = serde_json::from_slice::<RegisterKeygenParticipantResponse>(data);
    let _ = serde_json::from_slice::<KeygenSessionStatusResponse>(data);

    if let Ok(req) = serde_json::from_slice::<CreateSigningSessionRequest>(data) {
        let _ = validate_create_signing_session_request(&req);
    }
    if let Ok(items) = serde_json::from_slice::<Vec<SigningBatchItem>>(data) {
        let _ = validate_batch_signing_request(&items);
    }
    let _ = serde_json::from_slice::<CreateSigningSessionResponse>(data);
    let _ = serde_json::from_slice::<SigningSessionStatusResponse>(data);
    let _ = serde_json::from_slice::<SigningReceipt>(data);

    if let Ok(req) = serde_json::from_slice::<ReserveKeySlotRequest>(data) {
        let _ = req.auth_scope();
    }
    if let Ok(req) = serde_json::from_slice::<ImportUserKeyRequest>(data) {
        let _ = req.auth_scope();
    }
    if let Ok(req) = serde_json::from_slice::<SignSingleRequest>(data) {
        let _ = req.auth_scope();
    }
    let _ = serde_json::from_slice::<SingleSigningStatusResponse>(data);
    let _ = serde_json::from_slice::<EnclavePublicKeyResponse>(data);
    let _ = serde_json::from_slice::<ListEnclavesResponse>(data);
    let _ = serde_json::from_slice::<HealthCheckResponse>(data);
    let _ = serde_json::from_slice::<ErrorResponse>(data);

    if let Ok(prepared) = serde_json::from_slice::<PreparedConfidentialCommand>(data) {
        let _ = prepared.envelope().validate_bounds();
    }
});
