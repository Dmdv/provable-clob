#![no_std]
#![no_main]

//! SDK-free pure `#![no_std]` RV64I + `Xkeccak` (`DecodeMode::Strict`) guest for
//! `a16z/binary-jolt@dc577ca4`.
//!
//! - Zero compressed (`C`), atomic (`A`), floating-point (`F`/`D`), CSR (`Zicsr`), or
//!   multiply/divide (`M`/`Zmmul`) instructions.
//! - Uses Binary Jolt's 1-cycle vectorized-port `KECCAKF_XOR` precompile
//!   (`opcode = 0x0b, funct3 = 1, funct7 = 0x61`, `x10 = state_ptr`, `x11 = block_ptr`).
//! - Matches `MemoryConfig { max_input_size: 65536, max_output_size: 4096,
//!   max_trusted_advice_size: 0, max_untrusted_advice_size: 0, stack_size: 131072, heap_size: 0 }`:
//!   `INPUT_START = 0x7FFE_0000`, `OUTPUT_START = 0x7FFF_0000`.

mod runtime;

use clob_core::{execute_batch_slab, BatchHeader};
use runtime::{BinaryJoltKeccak256, MAX_INPUT_SIZE};

/// Guest entry point. The batch length comes from the header's `order_count`; see
/// [`runtime::input`] for what the host has to check.
#[no_mangle]
extern "C" fn guest_main() -> ! {
    // `order_count` is at offset 12..16 of the 64-byte `BatchHeader`.
    let batch_len = BatchHeader::expected_batch_len(runtime::read_input_u32(12))
        .filter(|&len| len <= MAX_INPUT_SIZE)
        .expect("batch exceeds max_input_size");
    let out = execute_batch_slab::<BinaryJoltKeccak256>(runtime::input(batch_len), None)
        .expect("valid batch framing");
    runtime::commit_and_halt(&out)
}
