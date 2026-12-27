#![no_std]

//! Clean-room deterministic Central Limit Order Book (CLOB) transition engine.
//!
//! Design properties:
//! - `#![no_std]` with zero heap allocation in the default flat-slab core.
//! - Fixed integer ticks and lots; zero floating-point arithmetic.
//! - `mul = 0`, `div_rem = 0` in the default matching path (power-of-two record strides
//!   and shift/mask indexing). Optional `fee-mul` feature enables fee multiplication for
//!   the RV64M `ell = 0` vs `ell > 0` ablation.
//! - Explicit self-trade prevention (Cancel-Incoming / Cancel-Resting) and checked overflow
//!   guards; malformed orders are deterministically rejected rather than panicking.
//! - Stateless single-batch execution: [`execute_batch_slab`] and [`execute_batch_btreemap`]
//!   start from an empty book, where `prev_state_root` is only a chaining tag mixed into the
//!   output digests.
//! - Authenticated state continuity: [`execute_warm_batch_slab`] and
//!   [`execute_warm_batch_btreemap`] first rebuild the book from a canonical snapshot that must
//!   hash to `prev_state_root`, the previous batch's `state_root`.
//! - Pluggable `BatchHasher` trait so native hosts use pure-Rust Keccak-256 while RV64IMAC
//!   guests inject Jolt's fused `KECCAK256_ABSORB_PERMUTE_INLINE`.
//!
//! SECURITY / PRIVACY NOTICE:
//! Intended exclusively for public, synthetic, deterministic zkVM benchmarks. Downstream
//! binary-field provers (`LayerZero-Labs/nullstar`, `a16z/binary-jolt`) are unaudited
//! research prototypes and are NOT zero-knowledge.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod hash;
pub mod slab;
pub mod warm;
pub mod wire;

#[cfg(feature = "alloc")]
pub mod btreemap;

pub use hash::{
    BatchHasher, Blake3Compression, Blake3Hasher, PureBlake3, PureKeccak256, PureSha256,
    Sha256Compression, Sha256Hasher,
};
pub use slab::{SlabBook, MAX_ORDERS, NUM_TICKS};
pub use warm::execute_warm_batch_slab;
pub use wire::{
    BatchHeader, BatchOutput, CommitMode, OrderCmd, OrderKind, RejectReason, Side, SnapshotHeader,
    SnapshotOrder, StpMode, WarmInput, HEADER_BYTES, MAX_BASE_TICK, MAX_FEE_BPS, MAX_ORDER_QTY,
    MAX_PRICE_TICK, MAX_SNAPSHOT_BYTES, ORDER_BYTES, OUTPUT_BYTES, SNAPSHOT_HEADER_BYTES,
    SNAPSHOT_MAGIC, SNAPSHOT_ORDER_BYTES, WARM_HEADER_BYTES, WARM_MAGIC, WARM_VERSION, WIRE_MAGIC,
    WIRE_VERSION,
};

/// Whether the `fee-mul` RV64M ablation feature is compiled into `clob-core`.
pub const FEE_MUL_ENABLED: bool = cfg!(feature = "fee-mul");

/// Whether the `per-order-commit` ablation feature forces per-order hashing in `clob-core`.
pub const PER_ORDER_COMMIT_FORCED: bool = cfg!(feature = "per-order-commit");

#[cfg(feature = "alloc")]
pub use btreemap::BTreeBook;
#[cfg(feature = "alloc")]
pub use warm::execute_warm_batch_btreemap;

/// Error returned when the outer framing of a batch is structurally invalid, or when a warm input
/// does not carry an authentic, canonical pre-state for its batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooShort,
    BadMagic,
    UnsupportedVersion,
    LengthMismatch,
    BaseTickOverflow,
    FeeBpsOutOfRange,
    /// A reserved bit is set, or a snapshot field is out of range or repeats an order ID.
    InvalidSnapshot,
    /// The resting orders are not in canonical order: bids from the highest tick down, then asks
    /// from the lowest tick up.
    SnapshotCanonicalOrder,
    /// The best bid of the snapshot is at or above its best ask.
    SnapshotCrossedBook,
    /// The snapshot does not hash to the `prev_state_root` of the batch.
    PreStateRootMismatch,
    /// The `ending_seq` of the snapshot is not the `start_seq` of the batch.
    SnapshotSeqMismatch,
    /// The snapshot and the batch disagree on `base_tick`.
    SnapshotBaseTickMismatch,
}

/// Canonical fill event serialized into the fill digest stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRecord {
    pub seq: u64,
    pub maker_order_id: u32,
    pub taker_order_id: u32,
    pub maker_trader_id: u32,
    pub taker_trader_id: u32,
    pub exec_price: u32,
    pub fill_qty: u64,
    pub fee: u64,
}

impl FillRecord {
    /// Fixed 48-byte little-endian canonical encoding (zero padding ambiguity).
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 48] {
        let mut buf = [0u8; 48];
        buf[0..8].copy_from_slice(&self.seq.to_le_bytes());
        buf[8..12].copy_from_slice(&self.maker_order_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.taker_order_id.to_le_bytes());
        buf[16..20].copy_from_slice(&self.maker_trader_id.to_le_bytes());
        buf[20..24].copy_from_slice(&self.taker_trader_id.to_le_bytes());
        buf[24..28].copy_from_slice(&self.exec_price.to_le_bytes());
        buf[28..32].copy_from_slice(&0u32.to_le_bytes());
        buf[32..40].copy_from_slice(&self.fill_qty.to_le_bytes());
        buf[40..48].copy_from_slice(&self.fee.to_le_bytes());
        buf
    }
}

/// Computes deterministic fill fee.
///
/// - Default core (`not(feature = "fee-mul")`): ignores `fee_bps` and returns `0` with zero
///   RV64M instructions.
/// - Optional `fee-mul` feature: computes `(fill_qty * exec_price * fee_bps) >> 14`
///   using widening `u128` multiplication (`MUL`/`MULHU`, zero `DIV`/`REM`), exercising the
///   zkVM M-lane (`ell > 0`) without intermediate `u64` overflow. The `>> 14` makes `fee_bps` a
///   fraction of `16_384`, not of `10_000` decimal basis points.
///
/// Every accepted fill yields an exact fee below `2^60`. Books accumulate fees with
/// `saturating_add`, so `total_fee` pins at `u64::MAX` identically in every backend once the
/// exact sum no longer fits (from 17 maximum-notional fills at `MAX_FEE_BPS`).
#[inline]
pub fn compute_fill_fee(fill_qty: u64, exec_price: u32, fee_bps: u64) -> u64 {
    #[cfg(feature = "fee-mul")]
    {
        // Use black_box on operands so LLVM cannot constant-fold away the M-extension MUL
        // when fee_bps is small, while widening to u128 so accepted orders
        // (fill_qty <= 2^40, exec_price < 2^20, fee_bps <= 16_384 -> product < 2^74,
        // shifted fee < 2^60 < u64::MAX) never overflow. Direct out-of-range callers saturate.
        let q = u128::from(core::hint::black_box(fill_qty));
        let p = u128::from(core::hint::black_box(u64::from(exec_price)));
        let b = u128::from(core::hint::black_box(fee_bps));
        // `q * p` is a 64x64 -> 128-bit product and can never overflow u128.
        let notional = q * p;
        let scaled = notional.saturating_mul(b) >> 14;
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }
    #[cfg(not(feature = "fee-mul"))]
    {
        let _ = (fill_qty, exec_price, fee_bps);
        0
    }
}

/// Execute a self-contained batch on a new, empty flat bounded slab using the caller-supplied hasher.
///
/// `prev_state_root` only tags the output digests; no prior resting orders are loaded.
pub fn execute_batch_slab<H: BatchHasher>(
    input: &[u8],
    trusted_seed: Option<&[u8; 64]>,
) -> Result<BatchOutput, DecodeError> {
    let header = BatchHeader::decode(input)?;
    let mut book = SlabBook::new(header.base_tick);
    book.execute_batch::<H>(&header, input, trusted_seed)
}

/// Execute a self-contained batch on a new, empty `BTreeMap` book using the caller-supplied hasher.
///
/// `prev_state_root` only tags the output digests; no prior resting orders are loaded.
#[cfg(feature = "alloc")]
pub fn execute_batch_btreemap<H: BatchHasher>(
    input: &[u8],
    trusted_seed: Option<&[u8; 64]>,
) -> Result<BatchOutput, DecodeError> {
    let header = BatchHeader::decode(input)?;
    let mut book = BTreeBook::new(header.base_tick);
    book.execute_batch::<H>(&header, input, trusted_seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_two_order_batch(base_tick: u32, tick: u32, qty: u64, fee_bps: u64) -> [u8; 128] {
        let header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick,
            order_count: 2,
            start_seq: 0,
            fee_bps,
            prev_state_root: [0x55; 32],
        };
        let o1 = OrderCmd::limit(1, 1, 1, Side::Ask, tick, qty, StpMode::CancelIncoming);
        let o2 = OrderCmd::limit(2, 2, 2, Side::Bid, tick, qty, StpMode::CancelIncoming);
        let mut buf = [0u8; HEADER_BYTES + 2 * ORDER_BYTES];
        buf[0..HEADER_BYTES].copy_from_slice(&header.encode());
        buf[HEADER_BYTES..HEADER_BYTES + ORDER_BYTES].copy_from_slice(&o1.encode());
        buf[HEADER_BYTES + ORDER_BYTES..].copy_from_slice(&o2.encode());
        buf
    }

    #[test]
    fn header_rejects_base_tick_and_fee_bps_out_of_range() {
        let bad_tick = encode_two_order_batch(MAX_BASE_TICK + 1, MAX_BASE_TICK + 1, 10, 0);
        assert_eq!(
            execute_batch_slab::<PureKeccak256>(&bad_tick, None),
            Err(DecodeError::BaseTickOverflow)
        );

        let bad_fee = encode_two_order_batch(10_000, 10_000, 10, MAX_FEE_BPS + 1);
        assert_eq!(
            execute_batch_slab::<PureKeccak256>(&bad_fee, None),
            Err(DecodeError::FeeBpsOutOfRange)
        );
    }

    #[test]
    fn execute_batch_rejects_short_and_long_slices_without_partial_mutation() {
        let full = encode_two_order_batch(10_000, 10_000, 10, 0);
        let header = BatchHeader::decode(&full).unwrap();
        assert_eq!(header.order_count, 2);

        // The header claims 2 orders; the slices carry 1 order, a torn second order, or no header.
        for len in [HEADER_BYTES + ORDER_BYTES, full.len() - 1, HEADER_BYTES, 0] {
            let mut slab = SlabBook::new(header.base_tick);
            assert_eq!(
                slab.execute_batch::<PureKeccak256>(&header, &full[..len], None),
                Err(DecodeError::LengthMismatch),
                "slab len={len}"
            );
            assert_eq!(slab.active_orders(), 0, "slab len={len}");

            #[cfg(feature = "alloc")]
            {
                let mut btree = BTreeBook::new(header.base_tick);
                assert_eq!(
                    btree.execute_batch::<PureKeccak256>(&header, &full[..len], None),
                    Err(DecodeError::LengthMismatch),
                    "btree len={len}"
                );
                assert_eq!(btree.active_orders(), 0, "btree len={len}");
            }
        }

        // Trailing bytes are not canonical either.
        let mut long = [0u8; HEADER_BYTES + 3 * ORDER_BYTES];
        long[..full.len()].copy_from_slice(&full);
        let mut slab = SlabBook::new(header.base_tick);
        assert_eq!(
            slab.execute_batch::<PureKeccak256>(&header, &long, None),
            Err(DecodeError::LengthMismatch)
        );
        assert_eq!(slab.active_orders(), 0);

        // The same book accepts the exact slice afterwards.
        assert_eq!(
            slab.execute_batch::<PureKeccak256>(&header, &full, None),
            execute_batch_slab::<PureKeccak256>(&full, None)
        );
    }

    #[test]
    fn header_decode_rejects_order_counts_that_do_not_match_the_slice() {
        let full = encode_two_order_batch(10_000, 10_000, 10, 0);
        for claimed in [0u32, 1, 3, 1 << 26, 1 << 27, (1 << 27) + 2, u32::MAX] {
            let mut bytes = full;
            bytes[12..16].copy_from_slice(&claimed.to_le_bytes());
            assert_eq!(
                BatchHeader::decode(&bytes),
                Err(DecodeError::LengthMismatch),
                "claimed={claimed}"
            );
        }
    }

    #[test]
    fn expected_batch_len_is_exact_or_none() {
        assert_eq!(BatchHeader::expected_batch_len(0), Some(64));
        assert_eq!(BatchHeader::expected_batch_len(1), Some(96));
        assert_eq!(BatchHeader::expected_batch_len(1_024), Some(32_832));
        // `64 + 32 * (2^32 - 1)` needs more than 32 bits.
        assert_eq!(
            BatchHeader::expected_batch_len(u32::MAX),
            usize::try_from(137_438_953_504_u64).ok()
        );
    }

    #[test]
    fn try_decode_at_is_bounded_and_matches_decode_at() {
        let full = encode_two_order_batch(10_000, 10_007, 10, 0);
        let second = OrderCmd::try_decode_at(&full, 1).expect("order 1 is in bounds");
        assert_eq!(second, OrderCmd::decode_at(&full, 1));
        assert_eq!(
            second,
            OrderCmd::limit(2, 2, 2, Side::Bid, 10_007, 10, StpMode::CancelIncoming)
        );

        assert_eq!(OrderCmd::try_decode_at(&full, 2), None);
        assert_eq!(OrderCmd::try_decode_at(&full[..full.len() - 1], 1), None);
        assert_eq!(OrderCmd::try_decode_at(&[], 0), None);
        for index in [usize::MAX, usize::MAX - 1, usize::MAX / ORDER_BYTES] {
            assert_eq!(OrderCmd::try_decode_at(&full, index), None, "index={index}");
        }
    }

    #[cfg(feature = "fee-mul")]
    #[test]
    fn total_fee_is_exact_for_16_max_fills_and_saturates_at_17() {
        const PAIRS: usize = 17;
        const LEN: usize = HEADER_BYTES + 2 * PAIRS * ORDER_BYTES;

        // Each pair is one maximum-notional fill at the 100% fee rate.
        let encode_pairs = |pairs: usize| {
            let mut buf = [0u8; LEN];
            let header = BatchHeader {
                version: WIRE_VERSION,
                flags: 0,
                base_tick: MAX_BASE_TICK,
                order_count: 2 * pairs as u32,
                start_seq: 0,
                fee_bps: MAX_FEE_BPS,
                prev_state_root: [0x55; 32],
            };
            buf[..HEADER_BYTES].copy_from_slice(&header.encode());
            for i in 0..2 * pairs {
                let id = i as u32 + 1;
                let (trader, side) = if i % 2 == 0 {
                    (1, Side::Ask)
                } else {
                    (2, Side::Bid)
                };
                let cmd = OrderCmd::limit(
                    u64::from(id),
                    id,
                    trader,
                    side,
                    MAX_PRICE_TICK,
                    MAX_ORDER_QTY,
                    StpMode::CancelIncoming,
                );
                let off = HEADER_BYTES + i * ORDER_BYTES;
                buf[off..off + ORDER_BYTES].copy_from_slice(&cmd.encode());
            }
            buf
        };

        // 16 * (2^60 - 2^40) = 2^64 - 2^44 still fits; one more fill does not.
        for (pairs, want) in [(16, u64::MAX - (1 << 44) + 1), (17, u64::MAX)] {
            let buf = encode_pairs(pairs);
            let input = &buf[..HEADER_BYTES + 2 * pairs * ORDER_BYTES];
            let slab = execute_batch_slab::<PureKeccak256>(input, None).unwrap();
            assert_eq!(slab.fill_count, pairs as u64);
            assert_eq!(slab.reject_count, 0);
            assert_eq!(slab.total_fee, want, "pairs={pairs}");

            #[cfg(feature = "alloc")]
            assert_eq!(
                execute_batch_btreemap::<PureKeccak256>(input, None).unwrap(),
                slab
            );
        }
    }

    #[cfg(feature = "fee-mul")]
    #[test]
    fn fee_mul_does_not_overflow_at_high_notional_or_max_valid_tick_qty() {
        // Boundary check: qty = 2^40, tick = 10_000, fee_bps = 16_384 (intermediate product exceeds u64).
        let boundary_batch = encode_two_order_batch(10_000, 10_000, MAX_ORDER_QTY, MAX_FEE_BPS);
        let slab_boundary = execute_batch_slab::<PureKeccak256>(&boundary_batch, None).unwrap();
        assert_eq!(slab_boundary.fill_count, 1);
        assert_eq!(slab_boundary.reject_count, 0);
        assert_eq!(slab_boundary.total_fee, 10_995_116_277_760_000);
        assert_eq!(
            compute_fill_fee(MAX_ORDER_QTY, 10_000, MAX_FEE_BPS),
            10_995_116_277_760_000
        );

        // Max valid (tick, qty, fee_bps): tick = MAX_PRICE_TICK (2^20 - 1), qty = 2^40, fee_bps = 16_384.
        let expected_max = u64::try_from(
            (u128::from(MAX_ORDER_QTY) * u128::from(MAX_PRICE_TICK) * u128::from(MAX_FEE_BPS))
                >> 14,
        )
        .expect("fits u64");
        assert_eq!(expected_max, 1_152_920_405_095_219_200);
        let max_batch =
            encode_two_order_batch(MAX_BASE_TICK, MAX_PRICE_TICK, MAX_ORDER_QTY, MAX_FEE_BPS);
        let slab_max = execute_batch_slab::<PureKeccak256>(&max_batch, None).unwrap();
        assert_eq!(slab_max.fill_count, 1);
        assert_eq!(slab_max.reject_count, 0);
        assert_eq!(slab_max.total_fee, expected_max);

        #[cfg(feature = "alloc")]
        {
            let btree_boundary =
                execute_batch_btreemap::<PureKeccak256>(&boundary_batch, None).unwrap();
            assert_eq!(btree_boundary, slab_boundary);
            let btree_max = execute_batch_btreemap::<PureKeccak256>(&max_batch, None).unwrap();
            assert_eq!(btree_max, slab_max);
        }
    }
}
