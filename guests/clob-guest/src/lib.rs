#![cfg_attr(feature = "guest", no_std)]

//! Shared guest support:
//! 1. Single-call-site, zero-multiplication Jolt Keccak-256 inline wrapper (`#[inline(never)]`
//!    keeps exactly ONE `KECCAK256_ABSORB_PERMUTE_INLINE` site in `.text`, keeping `r_pool` at
//!    3,138 and `w_f <= 15` for `nullstar` full-program mode).
//! 2. Zero-MUL `__wrap_memset` shim for RV64IMAC: the prebuilt `compiler-builtins` `memset` splats
//!    the fill byte with shifts and ORs in source, but LLVM lowers the splat to one RV64M `MULHU`
//!    per call (`>= 16 B`, constant `0x1_0101_0100`), which otherwise activates `nullstar`'s
//!    M-lane (`ell > 0`) on guests with zero arithmetic multiplications.

use clob_core::hash::{BatchHasher, KECCAK_RATE_BYTES, KECCAK_RATE_U64};

/// Single non-inlined Keccak-256 absorb+permute call site so LLVM never duplicates the
/// inline's 3,043-row static template across multiple call sites in the ROM table (`w_f <= 15`).
/// In `nullstar` full-program mode each call executes ~3,131 active rows on top of its guest step.
#[inline(never)]
fn absorb_permute_single_site(state: &mut [u64; 25], block: &[u64; KECCAK_RATE_U64]) {
    // SAFETY: `state` (25 × u64) and `block` (17 × u64) are distinct 8-byte aligned regions.
    unsafe {
        jolt_inlines_keccak256::keccak256_absorb_permute(state.as_mut_ptr(), block.as_ptr().cast());
    }
}

// Zero-MUL `memset` replacement linked via `-Clink-arg=--wrap=memset`.
// 39 pure RV64I instructions. The prebuilt `compiler-builtins` `memset` executes one `MULHU` per
// call (`>= 16 B`) because LLVM lowers its shift/OR byte splat to a multiply-high by
// `0x1_0101_0100`; splatting here with explicit shifts/ORs keeps the M-lane inactive (`ell = 0`).
#[cfg(all(feature = "guest", target_arch = "riscv64"))]
core::arch::global_asm!(
    ".section .text.__wrap_memset, \"ax\", @progbits",
    ".globl __wrap_memset",
    ".type __wrap_memset, @function",
    "__wrap_memset:",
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
    ".size __wrap_memset, . - __wrap_memset",
);

/// Streaming Keccak-256 hasher backed by Jolt's fused `KECCAK256_ABSORB_PERMUTE_INLINE`.
pub struct JoltKeccak256 {
    state: [u64; 25],
    buf: [u64; KECCAK_RATE_U64],
    buf_len: usize,
}

impl JoltKeccak256 {
    #[inline(always)]
    fn buf_bytes_mut(&mut self) -> &mut [u8; KECCAK_RATE_BYTES] {
        // SAFETY: `[u64; 17]` is 136 initialized bytes and `u8` has alignment 1.
        unsafe { &mut *self.buf.as_mut_ptr().cast() }
    }

    #[inline(never)]
    fn absorb_buf(&mut self) {
        absorb_permute_single_site(&mut self.state, &self.buf);
        self.buf_len = 0;
    }
}

impl BatchHasher for JoltKeccak256 {
    #[inline]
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
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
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

/// Whether both inline operands meet the 8-byte alignment that Jolt's RV64 inline expansions need:
/// they access `[u32; N]` operands with `LD`/`SD`, while `u32` slices only guarantee 4 bytes.
#[cfg(all(feature = "guest", target_arch = "riscv64"))]
#[inline(always)]
fn both_aligned_8(state: &[u32; 8], input: &[u32]) -> bool {
    ((state.as_ptr() as usize) | (input.as_ptr() as usize)) & 7 == 0
}

/// 8-byte aligned stack copy of an under-aligned inline operand.
#[cfg(all(feature = "guest", target_arch = "riscv64"))]
#[repr(C, align(8))]
struct Aligned8<T>(T);

/// Only `SHA256_INIT_INLINE` site in `.text`; `#[inline(never)]` keeps its template unique in ROM.
///
/// # Safety
///
/// `state` must be valid for writing 32 bytes, `block` valid for reading 64 bytes, both 8-byte
/// aligned and not overlapping.
#[cfg(all(feature = "guest", target_arch = "riscv64"))]
#[inline(never)]
unsafe fn raw_sha256_init(state: *mut [u32; 8], block: *const [u32; 16]) {
    use jolt_inlines_sha2::{INLINE_OPCODE, SHA256_INIT_FUNCT3, SHA256_INIT_FUNCT7};
    // SAFETY: the caller guarantees validity and alignment. The inline reads `block`, writes
    // `state`, and touches no other architectural register, memory or stack.
    unsafe {
        core::arch::asm!(
            ".insn r {opcode}, {funct3}, {funct7}, x0, {rs1}, {rs2}",
            opcode = const INLINE_OPCODE,
            funct3 = const SHA256_INIT_FUNCT3,
            funct7 = const SHA256_INIT_FUNCT7,
            rs1 = in(reg) state,
            rs2 = in(reg) block,
            options(nostack)
        );
    }
}

/// Only `SHA256_INLINE` site in `.text`; `#[inline(never)]` keeps its template unique in ROM.
///
/// # Safety
///
/// `state` must be valid for reading and writing 32 bytes, `block` valid for reading 64 bytes,
/// both initialized, 8-byte aligned and not overlapping.
#[cfg(all(feature = "guest", target_arch = "riscv64"))]
#[inline(never)]
unsafe fn raw_sha256_compress(state: *mut [u32; 8], block: *const [u32; 16]) {
    use jolt_inlines_sha2::{INLINE_OPCODE, SHA256_FUNCT3, SHA256_FUNCT7};
    // SAFETY: the caller guarantees validity and alignment. The inline reads both operands,
    // writes `state`, and touches no other architectural register, memory or stack.
    unsafe {
        core::arch::asm!(
            ".insn r {opcode}, {funct3}, {funct7}, x0, {rs1}, {rs2}",
            opcode = const INLINE_OPCODE,
            funct3 = const SHA256_FUNCT3,
            funct7 = const SHA256_FUNCT7,
            rs1 = in(reg) state,
            rs2 = in(reg) block,
            options(nostack)
        );
    }
}

/// Only `BLAKE3_INLINE` site in `.text`; `#[inline(never)]` keeps its template unique in ROM.
///
/// # Safety
///
/// `cv` must be valid for reading and writing 32 bytes, `msg_meta` valid for reading 80 bytes,
/// both initialized, 8-byte aligned and not overlapping.
#[cfg(all(feature = "guest", target_arch = "riscv64"))]
#[inline(never)]
unsafe fn raw_blake3_compress(cv: *mut [u32; 8], msg_meta: *const [u32; 20]) {
    use jolt_inlines_blake3::{BLAKE3_FUNCT3, BLAKE3_FUNCT7, INLINE_OPCODE};
    // SAFETY: the caller guarantees validity and alignment. The inline reads both operands,
    // writes `cv`, and touches no other architectural register, memory or stack.
    unsafe {
        core::arch::asm!(
            ".insn r {opcode}, {funct3}, {funct7}, x0, {rs1}, {rs2}",
            opcode = const INLINE_OPCODE,
            funct3 = const BLAKE3_FUNCT3,
            funct7 = const BLAKE3_FUNCT7,
            rs1 = in(reg) cv,
            rs2 = in(reg) msg_meta,
            options(nostack)
        );
    }
}

/// Single-site Jolt `SHA256_INIT_INLINE` + `SHA256_INLINE` compression backend (`w_f <= 15`).
///
/// Operands from the 8-byte aligned [`clob_core::Sha256Hasher`] go straight to the inline;
/// operands that are only 4-byte aligned are staged through aligned stack copies.
pub struct JoltSha256Backend;

impl clob_core::Sha256Compression for JoltSha256Backend {
    #[inline]
    fn compress_initial(state: &mut [u32; 8], block_be_bytes: &[u32; 16]) {
        #[cfg(all(feature = "guest", target_arch = "riscv64"))]
        if both_aligned_8(state, block_be_bytes) {
            // SAFETY: the references are valid and disjoint; alignment was just checked.
            unsafe { raw_sha256_init(state, block_be_bytes) };
        } else {
            let mut aligned_state = Aligned8(*state);
            let aligned_block = Aligned8(*block_be_bytes);
            // SAFETY: both operands are live, disjoint, 8-byte aligned locals.
            unsafe { raw_sha256_init(&mut aligned_state.0, &aligned_block.0) };
            *state = aligned_state.0;
        }
        #[cfg(not(all(feature = "guest", target_arch = "riscv64")))]
        {
            clob_core::hash::PureSha256Backend::compress_initial(state, block_be_bytes);
        }
    }

    #[inline]
    fn compress(state: &mut [u32; 8], block_be_bytes: &[u32; 16]) {
        #[cfg(all(feature = "guest", target_arch = "riscv64"))]
        if both_aligned_8(state, block_be_bytes) {
            // SAFETY: the references are valid and disjoint; alignment was just checked.
            unsafe { raw_sha256_compress(state, block_be_bytes) };
        } else {
            let mut aligned_state = Aligned8(*state);
            let aligned_block = Aligned8(*block_be_bytes);
            // SAFETY: both operands are live, disjoint, 8-byte aligned locals.
            unsafe { raw_sha256_compress(&mut aligned_state.0, &aligned_block.0) };
            *state = aligned_state.0;
        }
        #[cfg(not(all(feature = "guest", target_arch = "riscv64")))]
        {
            clob_core::hash::PureSha256Backend::compress(state, block_be_bytes);
        }
    }
}

/// Streaming SHA-256 hasher backed by single-site Jolt `SHA256_INIT_INLINE`/`SHA256_INLINE`.
pub type JoltSha256 = clob_core::Sha256Hasher<JoltSha256Backend>;

/// Single-site Jolt `BLAKE3_INLINE` compression backend (`w_f <= 15`).
///
/// Operands from the 8-byte aligned [`clob_core::Blake3Hasher`] go straight to the inline;
/// operands that are only 4-byte aligned are staged through aligned stack copies.
pub struct JoltBlake3Backend;

impl clob_core::Blake3Compression for JoltBlake3Backend {
    #[inline]
    fn compress(cv: &mut [u32; 8], msg_meta: &[u32; 20]) {
        #[cfg(all(feature = "guest", target_arch = "riscv64"))]
        if both_aligned_8(cv, msg_meta) {
            // SAFETY: the references are valid and disjoint; alignment was just checked.
            unsafe { raw_blake3_compress(cv, msg_meta) };
        } else {
            let mut aligned_cv = Aligned8(*cv);
            let aligned_msg_meta = Aligned8(*msg_meta);
            // SAFETY: both operands are live, disjoint, 8-byte aligned locals.
            unsafe { raw_blake3_compress(&mut aligned_cv.0, &aligned_msg_meta.0) };
            *cv = aligned_cv.0;
        }
        #[cfg(not(all(feature = "guest", target_arch = "riscv64")))]
        {
            clob_core::hash::PureBlake3Backend::compress(cv, msg_meta);
        }
    }
}

/// Streaming standard BLAKE3 hasher backed by single-site Jolt `BLAKE3_INLINE`.
pub type JoltBlake3 = clob_core::Blake3Hasher<JoltBlake3Backend>;

/// Single-site `nullstar` read-only Keccak-f[1600] advice instruction (`0x0200200b`).
///
/// ABI (`nullstar::zkvm::prover::keccak_shout`):
/// - `rs1` points to 25 8-byte-aligned `u64` input lanes.
/// - `rd` receives the guest address of the 25 `u64` output lanes in untrusted advice RAM.
/// - Prover authenticates the input/output binding via `--checked-stores` or `--shout`
///   (compact or GKR endpoint), replacing the `~3,131` active inline rows per call with a
///   55-row (checked stores) or 30-row (shout) template plus 118 extra guest steps.
#[inline(never)]
fn keccak_f1600_nullstar_advice(state: &mut [u64; 25]) {
    #[cfg(all(feature = "guest", target_arch = "riscv64"))]
    unsafe {
        let out_ptr: *const u64;
        core::arch::asm!(
            ".insn r 0x0b, 2, 1, {out}, {inp}, x0",
            inp = in(reg) state.as_ptr(),
            out = lateout(reg) out_ptr,
            options(nostack)
        );
        let mut i = 0;
        while i < 25 {
            state[i] = *out_ptr.add(i);
            i += 1;
        }
    }
    #[cfg(not(all(feature = "guest", target_arch = "riscv64")))]
    {
        let _ = state;
        panic!("NullstarCheckedKeccak256 requires riscv64 guest target");
    }
}

/// Streaming Keccak-256 hasher backed by `nullstar`'s dedicated Keccak-f advice instruction.
///
/// Produces bit-for-bit identical digests to [`JoltKeccak256`] and [`clob_core::PureKeccak256`].
#[repr(C, align(8))]
pub struct NullstarCheckedKeccak256 {
    state: [u64; 25],
    buf: [u64; KECCAK_RATE_U64],
    buf_len: usize,
}

impl NullstarCheckedKeccak256 {
    #[inline(always)]
    fn buf_bytes_mut(&mut self) -> &mut [u8; KECCAK_RATE_BYTES] {
        // SAFETY: `[u64; 17]` is 136 initialized bytes and `u8` has alignment 1.
        unsafe { &mut *self.buf.as_mut_ptr().cast() }
    }

    #[inline(never)]
    fn absorb_buf(&mut self) {
        let mut i = 0;
        while i < KECCAK_RATE_U64 {
            self.state[i] ^= self.buf[i];
            i += 1;
        }
        keccak_f1600_nullstar_advice(&mut self.state);
        self.buf_len = 0;
    }
}

impl BatchHasher for NullstarCheckedKeccak256 {
    #[inline]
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
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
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
