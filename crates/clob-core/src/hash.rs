//! Zero-multiplication Keccak-256 abstraction for `clob-core`.
//!
//! - Native hosts / reference checks use [`PureKeccak256`] (pure `#![no_std]` Keccak-f[1600],
//!   zero external dependencies, verified bit-for-bit against standard Ethereum Keccak-256).
//! - RV64IMAC Jolt guests implement [`BatchHasher`] on top of Jolt's fused
//!   `KECCAK256_ABSORB_PERMUTE_INLINE` (`jolt-inlines-keccak256`), using subtraction-based
//!   136-byte rate-block framing so `mul == 0` and `div_rem == 0` are preserved.

pub const KECCAK_RATE_BYTES: usize = 136;
pub const KECCAK_RATE_U64: usize = 17;

pub trait BatchHasher {
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> [u8; 32];

    #[inline]
    fn digest(data: &[u8]) -> [u8; 32]
    where
        Self: Sized,
    {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// Pure `#![no_std]` Keccak-256 implementation (zero `mul`, zero `div_rem`, zero dependencies).
#[derive(Clone)]
pub struct PureKeccak256 {
    state: [u64; 25],
    buf: [u8; KECCAK_RATE_BYTES],
    buf_len: usize,
}

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + y * 5] ^= d;
            }
        }
        let mut last = state[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = state[j];
            state[j] = last.rotate_left(RHO[i]);
            last = tmp;
        }
        for row in 0..5 {
            let base = row * 5;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

impl PureKeccak256 {
    #[inline]
    fn absorb_block(&mut self, block: &[u8]) {
        let mut i = 0;
        while i < KECCAK_RATE_U64 {
            let off = i << 3;
            let lane = u64::from_le_bytes([
                block[off],
                block[off + 1],
                block[off + 2],
                block[off + 3],
                block[off + 4],
                block[off + 5],
                block[off + 6],
                block[off + 7],
            ]);
            self.state[i] ^= lane;
            i += 1;
        }
        keccak_f1600(&mut self.state);
    }
}

impl Default for PureKeccak256 {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchHasher for PureKeccak256 {
    fn new() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; KECCAK_RATE_BYTES],
            buf_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        let total = data.len();
        if self.buf_len > 0 {
            let need = KECCAK_RATE_BYTES - self.buf_len;
            let take = if total < need { total } else { need };
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == KECCAK_RATE_BYTES {
                let blk = self.buf;
                self.absorb_block(&blk);
                self.buf_len = 0;
            }
        }
        while total - offset >= KECCAK_RATE_BYTES {
            self.absorb_block(&data[offset..offset + KECCAK_RATE_BYTES]);
            offset += KECCAK_RATE_BYTES;
        }
        let rem = total - offset;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let mut i = self.buf_len;
        self.buf[i] = 0x01;
        i += 1;
        while i < KECCAK_RATE_BYTES {
            self.buf[i] = 0;
            i += 1;
        }
        self.buf[KECCAK_RATE_BYTES - 1] |= 0x80;
        let blk = self.buf;
        self.absorb_block(&blk);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.state[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.state[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.state[2].to_le_bytes());
        out[24..32].copy_from_slice(&self.state[3].to_le_bytes());
        out
    }
}

/// Low-level SHA-256 compression backend (pure `#![no_std]` or Jolt inline custom instruction).
///
/// `block` holds 16 big-endian-encoded `u32` words (i.e. raw 64-byte block reinterpreted as
/// `[u32; 16]` on little-endian targets, matching `jolt-inlines-sha2`'s ABI).
pub trait Sha256Compression {
    fn compress_initial(state: &mut [u32; 8], block_be_bytes: &[u32; 16]);
    fn compress(state: &mut [u32; 8], block_be_bytes: &[u32; 16]);
}

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Pure `#![no_std]` SHA-256 compression backend (zero `mul`, zero `div_rem`).
pub struct PureSha256Backend;

impl Sha256Compression for PureSha256Backend {
    fn compress_initial(state: &mut [u32; 8], block_be_bytes: &[u32; 16]) {
        *state = SHA256_IV;
        Self::compress(state, block_be_bytes);
    }

    #[allow(clippy::many_single_char_names)]
    fn compress(state: &mut [u32; 8], block_be_bytes: &[u32; 16]) {
        let mut schedule = [0u32; 64];
        let mut idx = 0;
        while idx < 16 {
            schedule[idx] = u32::from_be(block_be_bytes[idx]);
            idx += 1;
        }
        while idx < 64 {
            let s0 = schedule[idx - 15].rotate_right(7)
                ^ schedule[idx - 15].rotate_right(18)
                ^ (schedule[idx - 15] >> 3);
            let s1 = schedule[idx - 2].rotate_right(17)
                ^ schedule[idx - 2].rotate_right(19)
                ^ (schedule[idx - 2] >> 10);
            schedule[idx] = schedule[idx - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[idx - 7])
                .wrapping_add(s1);
            idx += 1;
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut round = 0;
        while round < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[round])
                .wrapping_add(schedule[round]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            round += 1;
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

/// Streaming FIPS 180-4 SHA-256 hasher generic over compression backend.
///
/// Struct layout is `repr(C, align(8))` so both `state` and `buf` are 8-byte aligned
/// as required by `jolt-inlines-sha2` doubleword loads on RV64.
#[repr(C, align(8))]
pub struct Sha256Hasher<C: Sha256Compression> {
    state: [u32; 8],
    buf: [u32; 16],
    total_len: u64,
    buf_len: usize,
    initial: bool,
    _marker: core::marker::PhantomData<C>,
}

/// Pure `#![no_std]` SHA-256 implementation implementing [`BatchHasher`].
pub type PureSha256 = Sha256Hasher<PureSha256Backend>;

impl<C: Sha256Compression> Sha256Hasher<C> {
    #[inline(always)]
    fn buf_bytes_mut(&mut self) -> &mut [u8; 64] {
        // SAFETY: `[u32; 16]` is 64 initialized bytes and `u8` has alignment 1.
        unsafe { &mut *self.buf.as_mut_ptr().cast() }
    }

    #[inline(never)]
    fn compress_buf(&mut self) {
        if self.initial {
            C::compress_initial(&mut self.state, &self.buf);
            self.initial = false;
        } else {
            C::compress(&mut self.state, &self.buf);
        }
        self.buf_len = 0;
    }
}

impl<C: Sha256Compression> Default for Sha256Hasher<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: Sha256Compression> BatchHasher for Sha256Hasher<C> {
    fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u32; 16],
            total_len: 0,
            buf_len: 0,
            initial: true,
            _marker: core::marker::PhantomData,
        }
    }

    #[inline(never)]
    fn update(&mut self, data: &[u8]) {
        let total = data.len();
        self.total_len = self.total_len.wrapping_add(total as u64);
        let mut offset = 0usize;
        while offset < total {
            let need = 64 - self.buf_len;
            let avail = total - offset;
            let take = if avail < need { avail } else { need };
            let start = self.buf_len;
            self.buf_bytes_mut()[start..start + take].copy_from_slice(&data[offset..offset + take]);
            self.buf_len = start + take;
            offset += take;
            if self.buf_len == 64 {
                self.compress_buf();
            }
        }
    }

    #[inline(never)]
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len << 3;
        let len = self.buf_len;
        self.buf_bytes_mut()[len] = 0x80;
        let mut i = len + 1;
        if len < 56 {
            while i < 56 {
                self.buf_bytes_mut()[i] = 0;
                i += 1;
            }
        } else {
            while i < 64 {
                self.buf_bytes_mut()[i] = 0;
                i += 1;
            }
            self.compress_buf();
            self.buf = [0u32; 16];
        }
        self.buf_bytes_mut()[56..64].copy_from_slice(&bit_len.to_be_bytes());
        self.compress_buf();

        let mut out = [0u8; 32];
        let mut w = 0;
        while w < 8 {
            out[w * 4..w * 4 + 4].copy_from_slice(&self.state[w].to_be_bytes());
            w += 1;
        }
        out
    }
}

/// Low-level BLAKE3 compression backend (pure `#![no_std]` or Jolt `BLAKE3_INLINE`).
///
/// `msg_meta` layout matches `jolt-inlines-blake3`:
/// - `0..16`: 16 little-endian message `u32` words
/// - `16..18`: 64-bit counter (`lo`, `hi`)
/// - `18`: `block_len` (`u32`)
/// - `19`: `flags` (`u32`)
pub trait Blake3Compression {
    fn compress(cv: &mut [u32; 8], msg_meta: &[u32; 20]);
}

const BLAKE3_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE3_MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const BLAKE3_CHUNK_START: u32 = 1 << 0;
const BLAKE3_CHUNK_END: u32 = 1 << 1;
const BLAKE3_PARENT: u32 = 1 << 2;
const BLAKE3_ROOT: u32 = 1 << 3;

#[inline(always)]
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline(always)]
fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

/// Pure `#![no_std]` BLAKE3 compression backend (zero `mul`, zero `div_rem`).
pub struct PureBlake3Backend;

impl Blake3Compression for PureBlake3Backend {
    fn compress(cv: &mut [u32; 8], msg_meta: &[u32; 20]) {
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            BLAKE3_IV[0],
            BLAKE3_IV[1],
            BLAKE3_IV[2],
            BLAKE3_IV[3],
            msg_meta[16],
            msg_meta[17],
            msg_meta[18],
            msg_meta[19],
        ];
        let mut m = [0u32; 16];
        m.copy_from_slice(&msg_meta[..16]);

        let mut r = 0;
        while r < 7 {
            blake3_round(&mut state, &m);
            if r < 6 {
                let mut permuted = [0u32; 16];
                let mut i = 0;
                while i < 16 {
                    permuted[i] = m[BLAKE3_MSG_PERMUTATION[i]];
                    i += 1;
                }
                m = permuted;
            }
            r += 1;
        }

        let mut i = 0;
        while i < 8 {
            cv[i] = state[i] ^ state[i + 8];
            i += 1;
        }
    }
}

/// Streaming standard BLAKE3 hasher (exact arbitrary-length chunking + Merkle CV stack)
/// generic over [`Blake3Compression`].
///
/// Struct fields are 8-byte aligned for `jolt-inlines-blake3` doubleword loads/stores.
#[repr(C, align(8))]
pub struct Blake3Hasher<C: Blake3Compression> {
    chunk_cv: [u32; 8],
    msg_meta: [u32; 20],
    cv_stack: [[u32; 8]; 54],
    chunk_counter: u64,
    cv_stack_len: usize,
    block_len: usize,
    blocks_compressed: u8,
    _marker: core::marker::PhantomData<C>,
}

/// Pure `#![no_std]` BLAKE3 implementation implementing [`BatchHasher`].
pub type PureBlake3 = Blake3Hasher<PureBlake3Backend>;

impl<C: Blake3Compression> Blake3Hasher<C> {
    #[inline(always)]
    fn block_bytes_mut(&mut self) -> &mut [u8; 64] {
        // SAFETY: first 16 `u32` words of `msg_meta` are 64 initialized bytes and `u8` has alignment 1.
        unsafe { &mut *self.msg_meta.as_mut_ptr().cast() }
    }

    #[inline(always)]
    fn chunk_len(&self) -> usize {
        ((self.blocks_compressed as usize) << 6) + self.block_len
    }

    #[inline(never)]
    fn compress_block(&mut self, block_len: u32, extra_flags: u32) {
        let start_flag = if self.blocks_compressed == 0 {
            BLAKE3_CHUNK_START
        } else {
            0
        };
        if (block_len as usize) < 64 {
            let mut i = block_len as usize;
            while i < 64 {
                self.block_bytes_mut()[i] = 0;
                i += 1;
            }
        }
        self.msg_meta[16] = self.chunk_counter as u32;
        self.msg_meta[17] = (self.chunk_counter >> 32) as u32;
        self.msg_meta[18] = block_len;
        self.msg_meta[19] = start_flag | extra_flags;
        C::compress(&mut self.chunk_cv, &self.msg_meta);
    }

    #[inline(never)]
    fn compress_parent(&mut self, left: [u32; 8], right: [u32; 8], extra_flags: u32) -> [u32; 8] {
        #[repr(align(8))]
        struct AlignedCv([u32; 8]);
        let mut cv = AlignedCv(BLAKE3_IV);
        self.msg_meta[0..8].copy_from_slice(&left);
        self.msg_meta[8..16].copy_from_slice(&right);
        self.msg_meta[16] = 0;
        self.msg_meta[17] = 0;
        self.msg_meta[18] = 64;
        self.msg_meta[19] = BLAKE3_PARENT | extra_flags;
        C::compress(&mut cv.0, &self.msg_meta);
        cv.0
    }

    #[inline(never)]
    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            self.cv_stack_len -= 1;
            let left = self.cv_stack[self.cv_stack_len];
            new_cv = self.compress_parent(left, new_cv, 0);
            total_chunks >>= 1;
        }
        self.cv_stack[self.cv_stack_len] = new_cv;
        self.cv_stack_len += 1;
    }
}

impl<C: Blake3Compression> Default for Blake3Hasher<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: Blake3Compression> BatchHasher for Blake3Hasher<C> {
    fn new() -> Self {
        Self {
            chunk_cv: BLAKE3_IV,
            msg_meta: [0u32; 20],
            cv_stack: [[0u32; 8]; 54],
            chunk_counter: 0,
            cv_stack_len: 0,
            block_len: 0,
            blocks_compressed: 0,
            _marker: core::marker::PhantomData,
        }
    }

    #[inline(never)]
    fn update(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        let total = data.len();
        while offset < total {
            if self.chunk_len() == 1024 {
                self.compress_block(64, BLAKE3_CHUNK_END);
                let chunk_cv = self.chunk_cv;
                let total_chunks = self.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_cv = BLAKE3_IV;
                self.chunk_counter = total_chunks;
                self.block_len = 0;
                self.blocks_compressed = 0;
            }
            if self.block_len == 64 {
                self.compress_block(64, 0);
                self.blocks_compressed += 1;
                self.block_len = 0;
            }
            let want_chunk = 1024 - self.chunk_len();
            let want_block = 64 - self.block_len;
            let want = if want_chunk < want_block {
                want_chunk
            } else {
                want_block
            };
            let avail = total - offset;
            let take = if avail < want { avail } else { want };
            let start = self.block_len;
            self.block_bytes_mut()[start..start + take]
                .copy_from_slice(&data[offset..offset + take]);
            self.block_len = start + take;
            offset += take;
        }
    }

    #[inline(never)]
    fn finalize(mut self) -> [u8; 32] {
        let root_cv = if self.cv_stack_len == 0 {
            let blen = self.block_len as u32;
            self.compress_block(blen, BLAKE3_CHUNK_END | BLAKE3_ROOT);
            self.chunk_cv
        } else {
            let blen = self.block_len as u32;
            self.compress_block(blen, BLAKE3_CHUNK_END);
            let mut cv = self.chunk_cv;
            while self.cv_stack_len > 1 {
                self.cv_stack_len -= 1;
                let left = self.cv_stack[self.cv_stack_len];
                cv = self.compress_parent(left, cv, 0);
            }
            self.cv_stack_len -= 1;
            let left = self.cv_stack[self.cv_stack_len];
            self.compress_parent(left, cv, BLAKE3_ROOT)
        };

        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&root_cv[i].to_le_bytes());
            i += 1;
        }
        out
    }
}
