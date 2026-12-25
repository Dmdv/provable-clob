#![cfg_attr(feature = "guest", no_std)]
#![cfg_attr(feature = "guest", no_main)]

use clob_core::execute_batch_slab;
use clob_guest::JoltKeccak256;
use core::ops::Deref;

#[jolt::provable(
    max_input_size = 65536,
    max_output_size = 4096,
    max_trusted_advice_size = 4096,
    max_untrusted_advice_size = 4096,
    stack_size = 131072,
    heap_size = 524288
)]
fn clob_trusted(
    batch: &[u8],
    seed_lo: jolt::TrustedAdvice<[u8; 32]>,
    seed_hi: jolt::TrustedAdvice<[u8; 32]>,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut seed = [0u8; 64];
    seed[0..32].copy_from_slice(seed_lo.deref());
    seed[32..64].copy_from_slice(seed_hi.deref());
    let out = execute_batch_slab::<JoltKeccak256>(batch, Some(&seed)).expect("valid batch framing");
    out.to_wire_tuple()
}
