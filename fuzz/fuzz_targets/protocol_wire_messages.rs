#![no_main]

use keymeld_core::confidential::{EnclaveEnvelope, RoutingHeader};
use keymeld_core::protocol::{EnclaveCommand, EnclaveOutcome};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = bincode::deserialize::<EnclaveCommand>(data);
    let _ = bincode::deserialize::<EnclaveOutcome>(data);
    let _ = serde_json::from_slice::<EnclaveEnvelope>(data);
    let _ = serde_json::from_slice::<RoutingHeader>(data);
});
