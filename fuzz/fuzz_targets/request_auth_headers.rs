#![no_main]

use keymeld_core::request_auth::{validate_timestamp, RequestAuth};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(parsed) = RequestAuth::parse(text) {
            let _ = validate_timestamp(parsed.timestamp, 1_790_000_000);
        }
    }
});
