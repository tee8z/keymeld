#![no_main]

use keymeld_core::escrow::{
    decode, ActionAttempt, EscrowContext, EscrowPolicy, EscrowRegistration, SignedEscrowPolicy,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode::<SignedEscrowPolicy>(data);
    let _ = decode::<EscrowPolicy>(data);
    let _ = decode::<EscrowContext>(data);
    let _ = decode::<EscrowRegistration>(data);
    let _ = decode::<ActionAttempt>(data);
});
