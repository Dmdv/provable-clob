#![no_std]
#![no_main]

//! Warm-book variant of `clob_slab_bj`: authenticates a `CLBW` pre-state snapshot, then executes
//! the batch on top of it. Same ISA subset, memory layout and runtime.

#[path = "../runtime.rs"]
mod runtime;

use clob_core::{execute_warm_batch_slab, WARM_HEADER_BYTES};
use runtime::BinaryJoltKeccak256;

/// Guest entry point. The input length comes from the frame header (`snapshot_len` at offset 8,
/// `batch_len` at 12); see [`runtime::input`] for what the host has to check.
#[no_mangle]
extern "C" fn guest_main() -> ! {
    let snapshot_len = runtime::read_input_u32(8) as usize;
    let batch_len = runtime::read_input_u32(12) as usize;
    // Two `u32` lengths plus 16 fit the 64-bit `usize` of this target.
    let warm = runtime::input(WARM_HEADER_BYTES + snapshot_len + batch_len);
    let out = execute_warm_batch_slab::<BinaryJoltKeccak256>(warm).expect("authentic warm input");
    runtime::commit_and_halt(&out)
}
