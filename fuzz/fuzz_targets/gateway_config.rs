#![no_main]

use std::collections::BTreeMap;

use keymeld_core::attestation::AttestationPolicy;
use keymeld_gateway::config::Config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let policy = AttestationPolicy::new(BTreeMap::from([(0u16, vec![0xab; 48])])).unwrap();
    let _ = policy.verify(data, &[0x02; 33], &[0x11; 32], 1_790_000_000);
    let _ = serde_yaml::from_slice::<Config>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = toml::from_str::<Config>(text);
    }
});
