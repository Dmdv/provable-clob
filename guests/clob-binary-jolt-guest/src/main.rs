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

use clob_core::hash::{BatchHasher, KECCAK_RATE_BYTES, KECCAK_RATE_U64};
use clob_core::{execute_batch_slab, BatchHeader};
use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};

const INPUT_START: usize = 0x7FFE_0000;
const MAX_INPUT_SIZE: usize = 65_536;
const OUTPUT_START: usize = 0x7FFF_0000;

global_asm!(
    ".section .text.start,\"ax\",@progbits",
    ".option push",
    ".option norvc",
    ".option norelax",
    ".globl _start",
    ".type _start,@function",
    "_start:",
    "    lla sp, __stack_top",
    "    andi sp, sp, -16",
    "    lla gp, __global_pointer$",
    "    call guest_main",
    "    ebreak",
    ".size _start, .-_start",
    ".option pop",
);

// Pure RV64I zero-MUL, alignment-safe `memset`, `memcpy`, and `memmove` (no C/A/M/Zicclsm).
global_asm!(
    ".section .text.memset,\"ax\",@progbits",
    ".option push",
    ".option norvc",
    ".option norelax",
    ".globl memset",
    ".type memset,@function",
    "memset:",
    "    mv t0, a0",
    "    beqz a2, 4f",
    "    andi a1, a1, 0xff",
    "    slli t1, a1, 8",
    "    or a1, a1, t1",
    "    slli t1, a1, 16",
    "    or a1, a1, t1",
    "    slli t1, a1, 32",
    "    or a1, a1, t1",
    "    li t2, 8",
    "    bltu a2, t2, 3f",
    "1:",
    "    andi t1, t0, 7",
    "    beqz t1, 20f",
    "    sb a1, 0(t0)",
    "    addi t0, t0, 1",
    "    addi a2, a2, -1",
    "    bnez a2, 1b",
    "    ret",
    "20:",
    "    li t2, 32",
    "21:",
    "    bltu a2, t2, 22f",
    "    sd a1, 0(t0)",
    "    sd a1, 8(t0)",
    "    sd a1, 16(t0)",
    "    sd a1, 24(t0)",
    "    addi t0, t0, 32",
    "    addi a2, a2, -32",
    "    j 21b",
    "22:",
    "    li t2, 8",
    "23:",
    "    bltu a2, t2, 3f",
    "    sd a1, 0(t0)",
    "    addi t0, t0, 8",
    "    addi a2, a2, -8",
    "    j 23b",
    "3:",
    "    beqz a2, 4f",
    "    sb a1, 0(t0)",
    "    addi t0, t0, 1",
    "    addi a2, a2, -1",
    "    j 3b",
    "4:",
    "    ret",
    ".size memset, .-memset",
    ".section .text.memcpy,\"ax\",@progbits",
    ".globl memcpy",
    ".type memcpy,@function",
    "memcpy:",
    "    mv t0, a0",
    "    mv t1, a1",
    "    beqz a2, 9f",
    "    xor t2, t0, t1",
    "    andi t2, t2, 7",
    "    bnez t2, 8f",
    "    li t2, 8",
    "    bltu a2, t2, 8f",
    "5:",
    "    andi t2, t0, 7",
    "    beqz t2, 6f",
    "    lbu t3, 0(t1)",
    "    sb t3, 0(t0)",
    "    addi t0, t0, 1",
    "    addi t1, t1, 1",
    "    addi a2, a2, -1",
    "    bnez a2, 5b",
    "    ret",
    "6:",
    "    li t2, 8",
    "7:",
    "    bltu a2, t2, 8f",
    "    ld t3, 0(t1)",
    "    sd t3, 0(t0)",
    "    addi t0, t0, 8",
    "    addi t1, t1, 8",
    "    addi a2, a2, -8",
    "    j 7b",
    "8:",
    "    beqz a2, 9f",
    "    lbu t3, 0(t1)",
    "    sb t3, 0(t0)",
    "    addi t0, t0, 1",
    "    addi t1, t1, 1",
    "    addi a2, a2, -1",
    "    j 8b",
    "9:",
    "    ret",
    ".size memcpy, .-memcpy",
    ".section .text.memmove,\"ax\",@progbits",
    ".globl memmove",
    ".type memmove,@function",
    "memmove:",
    "    beq a0, a1, 12f",
    "    bltu a0, a1, memcpy",
    "    mv t0, a0",
    "    mv t1, a1",
    "    add t0, t0, a2",
    "    add t1, t1, a2",
    "11:",
    "    beqz a2, 12f",
    "    addi t0, t0, -1",
    "    addi t1, t1, -1",
    "    lbu t3, 0(t1)",
    "    sb t3, 0(t0)",
    "    addi a2, a2, -1",
    "    j 11b",
    "12:",
    "    ret",
    ".size memmove, .-memmove",
    ".option pop",
);

/// Binary Jolt 1-cycle `KECCAKF_XOR` precompile (`funct7 = 0x61, funct3 = 1, opcode = 0x0b`).
#[inline(never)]
fn keccakf_xor_port(state: &mut [u64; 25], block: &[u64; KECCAK_RATE_U64]) {
    // SAFETY: both `state` (25 × u64) and `block` (17 × u64) are 8-byte aligned and live.
    unsafe {
        asm!(
            ".insn r 0x0b, 1, 0x61, x0, x0, x0",
            in("x10") state.as_mut_ptr(),
            in("x11") block.as_ptr(),
            options(nostack),
        );
    }
}

/// Streaming Keccak-256 hasher backed by Binary Jolt's `KECCAKF_XOR` port precompile.
#[repr(C, align(8))]
struct BinaryJoltKeccak256 {
    state: [u64; 25],
    buf: [u64; KECCAK_RATE_U64],
    buf_len: usize,
}

impl BinaryJoltKeccak256 {
    #[inline(always)]
    fn buf_bytes_mut(&mut self) -> &mut [u8; KECCAK_RATE_BYTES] {
        // SAFETY: `[u64; 17]` is 136 initialized bytes and `u8` has alignment 1.
        unsafe { &mut *self.buf.as_mut_ptr().cast() }
    }

    #[inline(never)]
    fn absorb_buf(&mut self) {
        keccakf_xor_port(&mut self.state, &self.buf);
        self.buf_len = 0;
    }
}

impl BatchHasher for BinaryJoltKeccak256 {
    fn new() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u64; KECCAK_RATE_U64],
            buf_len: 0,
        }
    }

    #[inline(never)]
    fn update(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        let total = data.len();
        while offset < total {
            let need = KECCAK_RATE_BYTES - self.buf_len;
            let avail = total - offset;
            let take = if avail < need { avail } else { need };
            let start = self.buf_len;
            self.buf_bytes_mut()[start..start + take].copy_from_slice(&data[offset..offset + take]);
            self.buf_len = start + take;
            offset += take;
            if self.buf_len == KECCAK_RATE_BYTES {
                self.absorb_buf();
            }
        }
    }

    #[inline(never)]
    fn finalize(mut self) -> [u8; 32] {
        let len = self.buf_len;
        let bytes = self.buf_bytes_mut();
        bytes[len] = 0x01;
        let mut i = len + 1;
        while i < KECCAK_RATE_BYTES {
            bytes[i] = 0;
            i += 1;
        }
        bytes[KECCAK_RATE_BYTES - 1] |= 0x80;
        self.absorb_buf();

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.state[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.state[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.state[2].to_le_bytes());
        out[24..32].copy_from_slice(&self.state[3].to_le_bytes());
        out
    }
}

/// Guest entry point.
///
/// Input framing trust boundary: the `JoltDevice` input window is memory-mapped, the VM zero-fills
/// unread capacity up to `MAX_INPUT_SIZE`, and no register carries `inputs.len()`. The guest
/// therefore derives the batch length from the header's `order_count` and cannot see a truncated
/// tail (it reads as zero bytes) or trailing bytes. Host and verifier wrappers MUST check that the
/// public `inputs.len() == HEADER_BYTES + order_count * ORDER_BYTES`; `binary-jolt-runner` does so
/// before tracing.
#[no_mangle]
extern "C" fn guest_main() -> ! {
    // Read `order_count` (offset 12..16 of the 64-byte BatchHeader) from the public input region.
    let order_count = unsafe {
        let base = INPUT_START as *const u8;
        u32::from_le_bytes([
            read_volatile(base.add(12)),
            read_volatile(base.add(13)),
            read_volatile(base.add(14)),
            read_volatile(base.add(15)),
        ])
    };
    let batch_len = BatchHeader::expected_batch_len(order_count)
        .filter(|&len| len <= MAX_INPUT_SIZE)
        .expect("batch exceeds max_input_size");

    // SAFETY: `[INPUT_START, INPUT_START + MAX_INPUT_SIZE)` is the host-populated read-only input window.
    let batch_slice = unsafe { core::slice::from_raw_parts(INPUT_START as *const u8, batch_len) };
    let out =
        execute_batch_slab::<BinaryJoltKeccak256>(batch_slice, None).expect("valid batch framing");
    let out_bytes = out.to_bytes();

    // Write the 96-byte BatchOutput as 12 aligned doublewords into the output region.
    unsafe {
        let dst = OUTPUT_START as *mut u64;
        let mut i = 0usize;
        while i < 12 {
            let off = i << 3;
            let word = u64::from_le_bytes([
                out_bytes[off],
                out_bytes[off + 1],
                out_bytes[off + 2],
                out_bytes[off + 3],
                out_bytes[off + 4],
                out_bytes[off + 5],
                out_bytes[off + 6],
                out_bytes[off + 7],
            ]);
            write_volatile(dst.add(i), word);
            i += 1;
        }
        // `jolt.success` (custom-2, funct3 3) ends a successful run cleanly.
        asm!(".insn i 0x5B, 3, x0, x0, 0", options(nostack));
    }
    unreached()
}

fn unreached() -> ! {
    loop {
        // SAFETY: self-branch after halt never executes; avoids compiler unreachable trap in Strict decode.
        unsafe { asm!("2: jal zero, 2b", options(nomem, nostack)) };
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: `ebreak` signals failure halt (`panic = true`) cleanly in Binary Jolt.
    unsafe { asm!("ebreak", options(nostack)) };
    unreached()
}
