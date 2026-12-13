#![no_main]

use keymeld_core::escrow::{
    decode,
    protocol::{
        BindEscrowRequest, EscrowCommand, EscrowResponse, ExecuteEscrowRequest,
        PrepareEscrowRequest,
    },
    ActionAttempt, Bip340Scope, ConditionProof, EscrowContext, EscrowPolicy, EscrowRegistration,
    SignedEscrowPolicy, SigningScope,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = decode::<SignedEscrowPolicy>(data) {
        let _ = policy.policy.validate();
    }
    if let Ok(policy) = decode::<EscrowPolicy>(data) {
        let _ = policy.validate();
    }
    if let Ok(ctx) = decode::<EscrowContext>(data) {
        let _ = ctx.validate();
    }
    if let Ok(reg) = decode::<EscrowRegistration>(data) {
        let _ = reg.validate_secret_commitments();
    }
    let _ = decode::<ActionAttempt>(data);
    if let Ok(cmd) = decode::<EscrowCommand>(data) {
        let _ = cmd.context.validate();
        let _ = cmd.digest();
    }
    let _ = decode::<BindEscrowRequest>(data);
    let _ = decode::<PrepareEscrowRequest>(data);
    if let Ok(exec) = decode::<ExecuteEscrowRequest>(data) {
        let _ = exec.validate();
    }
    if let Ok(resp) = decode::<EscrowResponse>(data) {
        let _ = resp.context.validate();
    }
    let _ = decode::<SigningScope>(data);
    let _ = decode::<Bip340Scope>(data);
    let _ = decode::<ConditionProof>(data);
});
