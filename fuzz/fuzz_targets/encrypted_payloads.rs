#![no_main]

use keymeld_core::confidential::{ConfidentialRequest, ConfidentialResponse};
use keymeld_core::crypto::{EncryptedData, SessionSecret};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let secret = SessionSecret::from_bytes([0x42u8; 32]);
    if let Ok(enc) = EncryptedData::from_bytes(data) {
        let _ = secret.decrypt(&enc, "fuzz-context");
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(enc) = EncryptedData::from_hex(text) {
            let _ = secret.decrypt(&enc, "fuzz-context");
        }
    }
    let _ = serde_json::from_slice::<ConfidentialRequest>(data);
    let _ = serde_json::from_slice::<ConfidentialResponse>(data);
});
