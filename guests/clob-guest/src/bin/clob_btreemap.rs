#![cfg_attr(feature = "guest", no_std)]
#![cfg_attr(feature = "guest", no_main)]

use clob_core::execute_batch_btreemap;
use clob_guest::JoltKeccak256;

#[jolt::provable(
    max_input_size = 65536,
    max_output_size = 4096,
    max_trusted_advice_size = 4096,
    max_untrusted_advice_size = 4096,
    stack_size = 131072,
    heap_size = 524288
)]
fn clob_btreemap(batch: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let out = execute_batch_btreemap::<JoltKeccak256>(batch, None).expect("valid batch framing");
    out.to_wire_tuple()
}
