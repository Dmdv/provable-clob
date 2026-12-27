//! Fixed-stride little-endian binary wire codec for deterministic CLOB batches.
//!
//! Layout:
//! - Header: 64 bytes (`HEADER_BYTES`)
//! - Orders: `order_count` records of 32 bytes (`ORDER_BYTES`, exact power of two)
//! - Output: 96 bytes (`OUTPUT_BYTES` = 3 × `[u8; 32]`)
//!
//! Using power-of-two record stride ensures `offset = 64 + (i << 5)` requires zero
//! multiplication or division instructions on RV64IMAC.

use crate::{DecodeError, MAX_ORDERS};

pub const WIRE_MAGIC: [u8; 4] = *b"CLOB";
pub const WIRE_VERSION: u16 = 1;
pub const HEADER_BYTES: usize = 64;
pub const ORDER_BYTES: usize = 32;
pub const OUTPUT_BYTES: usize = 96;

/// Maximum single-order quantity (`2^40` lots). Combined with [`MAX_PRICE_TICK`] (`< 2^20`)
/// and [`MAX_FEE_BPS`] (`<= 2^14`), the widening `u128` product `qty * price_tick * fee_bps`
/// is strictly `< 2^74` (zero `u128` overflow) and the shifted fee `>> 14` is strictly `< 2^60`
/// (exact `u64`, zero truncation).
pub const MAX_ORDER_QTY: u64 = 1u64 << 40;

/// Maximum valid price tick (`2^20 - 1 = 1_048_575`).
pub const MAX_PRICE_TICK: u32 = (1u32 << 20) - 1;

/// Maximum valid batch `base_tick` (`2^20 - 256 = 1_048_320`), ensuring every in-window
/// tick `base_tick + 0..=255` (half-open offsets `0..256`) satisfies `<= MAX_PRICE_TICK`.
pub const MAX_BASE_TICK: u32 = (1u32 << 20) - 256;

/// Maximum valid `fee_bps` (`16_384 = 2^14`, i.e. 100% of notional under `>> 14` scaling).
///
/// Despite its name, the wire field uses this power-of-two denominator, not decimal basis
/// points (`10_000`), so fee scaling needs no `DIV`/`REM`. The field is range-checked in every
/// build but otherwise ignored (every fee is `0`) unless `feature = "fee-mul"` is enabled.
pub const MAX_FEE_BPS: u64 = 16_384;

/// Bit 0 in `BatchHeader::flags`: commit per order instead of once per batch (used for per-order vs batch commitment benchmarks).
pub const FLAG_PER_ORDER_COMMIT: u16 = 1 << 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OrderKind {
    Limit = 0,
    Cancel = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StpMode {
    CancelIncoming = 0,
    CancelResting = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CommitMode {
    Batch = 0,
    PerOrder = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RejectReason {
    BadSequence = 1,
    InvalidOrderId = 2,
    InvalidTraderId = 3,
    InvalidField = 4,
    QuantityOverflow = 5,
    PriceOutOfRange = 6,
    DuplicateOrderId = 7,
    BookFull = 8,
    SelfTradePrevented = 9,
    OrderNotFound = 10,
    UnauthorizedCancel = 11,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    pub version: u16,
    pub flags: u16,
    pub base_tick: u32,
    pub order_count: u32,
    pub start_seq: u64,
    /// Fee rate in units of `1 / 16_384` (see [`MAX_FEE_BPS`]); ignored without `fee-mul`.
    pub fee_bps: u64,
    /// Mixed into both output digests. Stateless execution never opens it, so there it does not
    /// authenticate a pre-state; warm execution requires it to be the digest of the snapshot.
    pub prev_state_root: [u8; 32],
}

impl BatchHeader {
    /// Exact canonical batch length (`HEADER_BYTES + order_count * ORDER_BYTES`), or `None` if
    /// it does not fit `usize` (reachable only where `usize` is narrower than 64 bits).
    #[inline]
    pub fn expected_batch_len(order_count: u32) -> Option<usize> {
        usize::try_from(order_count)
            .ok()
            .and_then(|count| count.checked_mul(ORDER_BYTES))
            .and_then(|n| n.checked_add(HEADER_BYTES))
    }

    #[inline]
    pub fn commit_mode(&self) -> CommitMode {
        #[cfg(feature = "per-order-commit")]
        {
            let _ = self.flags;
            CommitMode::PerOrder
        }
        #[cfg(not(feature = "per-order-commit"))]
        {
            if (self.flags & FLAG_PER_ORDER_COMMIT) != 0 {
                CommitMode::PerOrder
            } else {
                CommitMode::Batch
            }
        }
    }

    pub fn encode(&self) -> [u8; HEADER_BYTES] {
        let mut out = [0u8; HEADER_BYTES];
        out[0..4].copy_from_slice(&WIRE_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.base_tick.to_le_bytes());
        out[12..16].copy_from_slice(&self.order_count.to_le_bytes());
        out[16..24].copy_from_slice(&self.start_seq.to_le_bytes());
        out[24..32].copy_from_slice(&self.fee_bps.to_le_bytes());
        out[32..64].copy_from_slice(&self.prev_state_root);
        out
    }

    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_BYTES {
            return Err(DecodeError::TooShort);
        }
        if bytes[0..4] != WIRE_MAGIC {
            return Err(DecodeError::BadMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != WIRE_VERSION {
            return Err(DecodeError::UnsupportedVersion);
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        let base_tick = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if base_tick > MAX_BASE_TICK {
            return Err(DecodeError::BaseTickOverflow);
        }
        let order_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if Self::expected_batch_len(order_count) != Some(bytes.len()) {
            return Err(DecodeError::LengthMismatch);
        }
        let start_seq = read_u64_le(bytes, 16);
        let fee_bps = read_u64_le(bytes, 24);
        if fee_bps > MAX_FEE_BPS {
            return Err(DecodeError::FeeBpsOutOfRange);
        }
        let mut prev_state_root = [0u8; 32];
        prev_state_root.copy_from_slice(&bytes[32..64]);
        Ok(Self {
            version,
            flags,
            base_tick,
            order_count,
            start_seq,
            fee_bps,
            prev_state_root,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderCmd {
    pub seq: u64,
    pub order_id: u32,
    pub trader_id: u32,
    pub price_tick: u32,
    pub kind_raw: u8,
    pub side_raw: u8,
    pub stp_raw: u8,
    pub reserved: u8,
    pub qty_lots: u64,
}

impl OrderCmd {
    pub const fn limit(
        seq: u64,
        order_id: u32,
        trader_id: u32,
        side: Side,
        price_tick: u32,
        qty_lots: u64,
        stp: StpMode,
    ) -> Self {
        Self {
            seq,
            order_id,
            trader_id,
            price_tick,
            kind_raw: OrderKind::Limit as u8,
            side_raw: side as u8,
            stp_raw: stp as u8,
            reserved: 0,
            qty_lots,
        }
    }

    pub const fn cancel(seq: u64, order_id: u32, trader_id: u32) -> Self {
        Self {
            seq,
            order_id,
            trader_id,
            price_tick: 0,
            kind_raw: OrderKind::Cancel as u8,
            side_raw: 0,
            stp_raw: 0,
            reserved: 0,
            qty_lots: 0,
        }
    }

    pub fn encode(&self) -> [u8; ORDER_BYTES] {
        let mut out = [0u8; ORDER_BYTES];
        out[0..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.order_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.trader_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.price_tick.to_le_bytes());
        out[20] = self.kind_raw;
        out[21] = self.side_raw;
        out[22] = self.stp_raw;
        out[23] = self.reserved;
        out[24..32].copy_from_slice(&self.qty_lots.to_le_bytes());
        out
    }

    /// Decodes the record at `index`, or returns `None` if it is not entirely inside `batch`.
    #[inline]
    pub fn try_decode_at(batch: &[u8], index: usize) -> Option<Self> {
        let end = index
            .checked_add(1)?
            .checked_mul(ORDER_BYTES)?
            .checked_add(HEADER_BYTES)?;
        (end <= batch.len()).then(|| Self::decode_at(batch, index))
    }

    /// Decodes the record at `index` without a recoverable bounds check.
    ///
    /// Callers must have validated `batch.len() >= HEADER_BYTES + (index + 1) * ORDER_BYTES`,
    /// as [`BatchHeader::decode`] does for every `index < order_count`. Use
    /// [`OrderCmd::try_decode_at`] for unvalidated input.
    ///
    /// # Panics
    ///
    /// Panics if the record is not entirely inside `batch`.
    #[inline]
    pub fn decode_at(batch: &[u8], index: usize) -> Self {
        let off = HEADER_BYTES + (index << 5);
        Self {
            seq: read_u64_le(batch, off),
            order_id: read_u32_le(batch, off + 8),
            trader_id: read_u32_le(batch, off + 12),
            price_tick: read_u32_le(batch, off + 16),
            kind_raw: batch[off + 20],
            side_raw: batch[off + 21],
            stp_raw: batch[off + 22],
            reserved: batch[off + 23],
            qty_lots: read_u64_le(batch, off + 24),
        }
    }
}

/// Deterministic public transition summary returned by the CLOB guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchOutput {
    pub state_root: [u8; 32],
    pub fill_digest: [u8; 32],
    pub ending_seq: u64,
    pub fill_count: u64,
    /// Rejected commands plus makers removed by `StpMode::CancelResting`.
    pub reject_count: u64,
    /// Saturating `u64` sum of fill fees. Each fee is exact (`< 2^60`), and so is any total up to
    /// `u64::MAX`; 17 or more maximum-notional fills at `MAX_FEE_BPS` saturate at `u64::MAX`.
    pub total_fee: u64,
}

impl BatchOutput {
    /// Fixed 96-byte tuple wire form (`([u8; 32], [u8; 32], [u8; 32])`) that Postcard
    /// serializes without varint overhead at exact deterministic byte offsets:
    /// - `0..32`: `state_root`
    /// - `32..64`: `fill_digest`
    /// - `64..72`: `ending_seq` (LE)
    /// - `72..80`: `fill_count` (LE)
    /// - `80..88`: `reject_count` (LE)
    /// - `88..96`: `total_fee` (LE)
    pub fn to_wire_tuple(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let mut meta = [0u8; 32];
        meta[0..8].copy_from_slice(&self.ending_seq.to_le_bytes());
        meta[8..16].copy_from_slice(&self.fill_count.to_le_bytes());
        meta[16..24].copy_from_slice(&self.reject_count.to_le_bytes());
        meta[24..32].copy_from_slice(&self.total_fee.to_le_bytes());
        (self.state_root, self.fill_digest, meta)
    }

    pub fn to_bytes(&self) -> [u8; OUTPUT_BYTES] {
        let (a, b, c) = self.to_wire_tuple();
        let mut out = [0u8; OUTPUT_BYTES];
        out[0..32].copy_from_slice(&a);
        out[32..64].copy_from_slice(&b);
        out[64..96].copy_from_slice(&c);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < OUTPUT_BYTES {
            return None;
        }
        let mut state_root = [0u8; 32];
        let mut fill_digest = [0u8; 32];
        state_root.copy_from_slice(&bytes[0..32]);
        fill_digest.copy_from_slice(&bytes[32..64]);
        Some(Self {
            state_root,
            fill_digest,
            ending_seq: read_u64_le(bytes, 64),
            fill_count: read_u64_le(bytes, 72),
            reject_count: read_u64_le(bytes, 80),
            total_fee: read_u64_le(bytes, 88),
        })
    }
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        bytes[off],
        bytes[off + 1],
        bytes[off + 2],
        bytes[off + 3],
        bytes[off + 4],
        bytes[off + 5],
        bytes[off + 6],
        bytes[off + 7],
    ])
}

// ---------------------------------------------------------------------------------------------
// Authenticated warm-book input: `CLBW` frame = canonical book snapshot + the batch that follows.
// ---------------------------------------------------------------------------------------------

/// Magic of the canonical book snapshot, the byte stream whose digest is `BatchOutput::state_root`.
pub const SNAPSHOT_MAGIC: [u8; 16] = *b"CLOB_STATE_V1\0\0\0";
pub const SNAPSHOT_HEADER_BYTES: usize = 96;
pub const SNAPSHOT_ORDER_BYTES: usize = 24;
/// Snapshot length of a full book (`1,024` resting orders).
pub const MAX_SNAPSHOT_BYTES: usize = SNAPSHOT_HEADER_BYTES + MAX_ORDERS * SNAPSHOT_ORDER_BYTES;

pub const WARM_MAGIC: [u8; 4] = *b"CLBW";
pub const WARM_VERSION: u16 = 1;
pub const WARM_HEADER_BYTES: usize = 16;

/// Byte offset of resting order `index` inside a snapshot, which is also the exact length of a
/// snapshot with `index` orders. Shifts keep the 24-byte stride free of RV64M instructions.
#[inline]
pub const fn snapshot_order_offset(index: usize) -> usize {
    SNAPSHOT_HEADER_BYTES + (index << 4) + (index << 3)
}

/// Borrowed parts of a warm input: the pre-state snapshot and the batch executed on top of it.
///
/// Layout (little-endian): `WARM_MAGIC`, `version: u16`, `reserved: u16 = 0`, `snapshot_len: u32`,
/// `batch_len: u32`, then exactly `snapshot_len` and `batch_len` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WarmInput<'a> {
    pub snapshot: &'a [u8],
    pub batch: &'a [u8],
}

impl<'a> WarmInput<'a> {
    /// Frame header for a snapshot and a batch of the given lengths.
    pub fn encode_header(snapshot_len: u32, batch_len: u32) -> [u8; WARM_HEADER_BYTES] {
        let mut out = [0u8; WARM_HEADER_BYTES];
        out[0..4].copy_from_slice(&WARM_MAGIC);
        out[4..6].copy_from_slice(&WARM_VERSION.to_le_bytes());
        out[8..12].copy_from_slice(&snapshot_len.to_le_bytes());
        out[12..16].copy_from_slice(&batch_len.to_le_bytes());
        out
    }

    /// Splits `bytes` into its two parts. The lengths must add up to exactly `bytes.len()`; the
    /// parts themselves are validated by [`SnapshotHeader::decode`] and [`BatchHeader::decode`].
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    pub fn decode(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.len() < WARM_HEADER_BYTES {
            return Err(DecodeError::TooShort);
        }
        if bytes[0..4] != WARM_MAGIC {
            return Err(DecodeError::BadMagic);
        }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != WARM_VERSION {
            return Err(DecodeError::UnsupportedVersion);
        }
        if (bytes[6] | bytes[7]) != 0 {
            return Err(DecodeError::InvalidSnapshot);
        }
        let snapshot_len = u64::from(read_u32_le(bytes, 8));
        let batch_len = u64::from(read_u32_le(bytes, 12));
        // Two `u32` lengths plus 16 cannot overflow `u64`.
        if WARM_HEADER_BYTES as u64 + snapshot_len + batch_len != bytes.len() as u64 {
            return Err(DecodeError::LengthMismatch);
        }
        let (snapshot, batch) = bytes[WARM_HEADER_BYTES..].split_at(snapshot_len as usize);
        Ok(Self { snapshot, batch })
    }
}

/// Snapshot header fields that decide whether a batch may continue from the snapshot.
///
/// The commitment anchor and the fill, reject and fee counters of the previous batch are covered by
/// the snapshot digest and have no effect on the next batch, so they are not decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub base_tick: u32,
    pub active_orders: u32,
    pub ending_seq: u64,
}

impl SnapshotHeader {
    /// Validates the 96-byte header and the exact length of `snapshot`, but not the orders.
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    pub fn decode(snapshot: &[u8]) -> Result<Self, DecodeError> {
        if snapshot.len() < SNAPSHOT_HEADER_BYTES {
            return Err(DecodeError::TooShort);
        }
        if snapshot[0..16] != SNAPSHOT_MAGIC
            || snapshot[88] > CommitMode::PerOrder as u8
            || snapshot[89..96] != [0u8; 7]
        {
            return Err(DecodeError::InvalidSnapshot);
        }
        let base_tick = read_u32_le(snapshot, 48);
        if base_tick > MAX_BASE_TICK {
            return Err(DecodeError::BaseTickOverflow);
        }
        let active_orders = read_u32_le(snapshot, 52);
        if active_orders > MAX_ORDERS as u32 {
            return Err(DecodeError::InvalidSnapshot);
        }
        if snapshot.len() != snapshot_order_offset(active_orders as usize) {
            return Err(DecodeError::LengthMismatch);
        }
        Ok(Self {
            base_tick,
            active_orders,
            ending_seq: read_u64_le(snapshot, 56),
        })
    }
}

/// One resting order of a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotOrder {
    pub side: Side,
    pub price_tick: u32,
    pub order_id: u32,
    pub trader_id: u32,
    pub qty: u64,
}

impl SnapshotOrder {
    /// Decodes one 24-byte record and applies the same field bounds as order entry. The price
    /// window and the canonical order depend on the book and are checked by its loader.
    ///
    /// # Panics
    ///
    /// Panics if `rec` is shorter than [`SNAPSHOT_ORDER_BYTES`].
    #[inline]
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    pub fn decode(rec: &[u8]) -> Result<Self, DecodeError> {
        let side = match rec[0] {
            0 => Side::Bid,
            1 => Side::Ask,
            _ => return Err(DecodeError::InvalidSnapshot),
        };
        let order = Self {
            side,
            price_tick: read_u32_le(rec, 4),
            order_id: read_u32_le(rec, 8),
            trader_id: read_u32_le(rec, 12),
            qty: read_u64_le(rec, 16),
        };
        if (rec[1] | rec[2] | rec[3]) != 0
            || order.order_id == 0
            || order.order_id == u32::MAX
            || order.trader_id == 0
            || order.qty == 0
            || order.qty > MAX_ORDER_QTY
        {
            return Err(DecodeError::InvalidSnapshot);
        }
        Ok(order)
    }
}
