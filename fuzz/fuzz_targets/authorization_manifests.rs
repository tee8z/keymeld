#![no_main]

use keymeld_core::authorization::{
    EnclaveRecipientAuthorization, RegistrationEnvelope, SignedRoster, SignedSessionManifest,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<SignedSessionManifest>(data);
    let _ = serde_json::from_slice::<SignedRoster>(data);
    let _ = serde_json::from_slice::<RegistrationEnvelope>(data);
    let _ = serde_json::from_slice::<EnclaveRecipientAuthorization>(data);
});
