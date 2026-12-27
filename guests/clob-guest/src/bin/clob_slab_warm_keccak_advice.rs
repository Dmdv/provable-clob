#![cfg_attr(feature = "guest", no_std)]
#![cfg_attr(feature = "guest", no_main)]

use clob_core::execute_warm_batch_slab;
use clob_guest::NullstarCheckedKeccak256;

#[jolt::provable(
    max_input_size = 65536,
    max_output_size = 4096,
    max_trusted_advice_size = 4096,
    max_untrusted_advice_size = 262144,
    stack_size = 131072,
    heap_size = 524288
)]
fn clob_slab_warm_keccak_advice(warm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let out =
        execute_warm_batch_slab::<NullstarCheckedKeccak256>(warm).expect("authentic warm input");
    out.to_wire_tuple()
}
