//! Independent native reference CLOB implementation (`clob-ref`).
//!
//! Written independently of `clob-core`'s flat slab using standard library collections
//! (`Vec` linear scan + external `sha3::Keccak256` crate) so differential tests verify both
//! the matching logic AND the `#![no_std]` Keccak-256 implementation against an independent oracle.
//!
//! All workloads are 100% synthetic, deterministic, and public.

pub mod generator;

use clob_core::wire::{
    BatchHeader, BatchOutput, CommitMode, OrderCmd, RejectReason, Side, HEADER_BYTES,
    MAX_ORDER_QTY, ORDER_BYTES,
};
use clob_core::{BatchHasher, DecodeError, MAX_BASE_TICK, MAX_ORDERS, NUM_TICKS};
use sha3::{Digest, Keccak256};
use std::collections::HashSet;

/// Independent `sha3::Keccak256` oracle implementing [`BatchHasher`].
pub struct Sha3KeccakOracle(Keccak256);

impl BatchHasher for Sha3KeccakOracle {
    fn new() -> Self {
        Self(Keccak256::new())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RefOrder {
    order_id: u32,
    trader_id: u32,
    side: Side,
    price_tick: u32,
    qty: u64,
    arrival_rank: u64,
    /// Resting before the batch started, i.e. loaded from a snapshot.
    carried: bool,
}

/// What a reference run knows beyond the provable output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceRun {
    pub output: BatchOutput,
    /// Canonical `CLOB_STATE_V1` bytes of the resulting book, whose digest is `output.state_root`.
    pub snapshot: Vec<u8>,
    /// Fills whose maker was resting before the batch started.
    pub carried_fills: u64,
    /// Cancels that removed an order resting before the batch started.
    pub carried_cancels: u64,
}

/// Independent reference CLOB transition using `Vec` scan and external `sha3::Keccak256`.
///
/// `fee_mul_enabled` mirrors the `clob-core/fee-mul` compile-time feature flag.
pub fn execute_reference(
    raw_input: &[u8],
    trusted_seed: Option<&[u8; 64]>,
    fee_mul_enabled: bool,
    force_per_order_commit: bool,
) -> Result<BatchOutput, DecodeError> {
    execute_reference_with_hasher::<Sha3KeccakOracle>(
        raw_input,
        trusted_seed,
        fee_mul_enabled,
        force_per_order_commit,
    )
}

/// Independent reference CLOB transition generic over [`BatchHasher`] (Keccak-256, SHA-256, BLAKE3).
pub fn execute_reference_with_hasher<H: BatchHasher>(
    raw_input: &[u8],
    trusted_seed: Option<&[u8; 64]>,
    fee_mul_enabled: bool,
    force_per_order_commit: bool,
) -> Result<BatchOutput, DecodeError> {
    run_reference::<H>(
        raw_input,
        trusted_seed,
        fee_mul_enabled,
        force_per_order_commit,
    )
    .map(|run| run.output)
}

/// Like [`execute_reference_with_hasher`], but also returns the canonical snapshot.
pub fn run_reference<H: BatchHasher>(
    raw_input: &[u8],
    trusted_seed: Option<&[u8; 64]>,
    fee_mul_enabled: bool,
    force_per_order_commit: bool,
) -> Result<ReferenceRun, DecodeError> {
    let header = BatchHeader::decode(raw_input)?;
    Ok(match_orders::<H>(
        &header,
        raw_input,
        Vec::new(),
        trusted_seed,
        fee_mul_enabled,
        force_per_order_commit,
    ))
}

/// Independent reference for [`clob_core::execute_warm_batch_slab`] (external `sha3::Keccak256`).
pub fn execute_warm_reference(
    warm_input: &[u8],
    fee_mul_enabled: bool,
    force_per_order_commit: bool,
) -> Result<BatchOutput, DecodeError> {
    run_warm_reference::<Sha3KeccakOracle>(warm_input, fee_mul_enabled, force_per_order_commit)
        .map(|run| run.output)
}

/// Independent reference for warm execution, generic over [`BatchHasher`].
///
/// Parses the frame and the snapshot without any `clob-core` codec. Canonical order is checked by
/// sorting instead of by streaming, and the book is a plain `Vec`.
pub fn run_warm_reference<H: BatchHasher>(
    warm_input: &[u8],
    fee_mul_enabled: bool,
    force_per_order_commit: bool,
) -> Result<ReferenceRun, DecodeError> {
    if warm_input.len() < 16 {
        return Err(DecodeError::TooShort);
    }
    let (frame, body) = warm_input.split_at(16);
    if &frame[..4] != b"CLBW" {
        return Err(DecodeError::BadMagic);
    }
    if frame[4..6] != [1, 0] {
        return Err(DecodeError::UnsupportedVersion);
    }
    if frame[6..8] != [0, 0] {
        return Err(DecodeError::InvalidSnapshot);
    }
    let snapshot_len = le_u32(&frame[8..12]) as usize;
    let batch_len = le_u32(&frame[12..16]) as usize;
    if snapshot_len.checked_add(batch_len) != Some(body.len()) {
        return Err(DecodeError::LengthMismatch);
    }
    let (snapshot, batch) = body.split_at(snapshot_len);
    let header = BatchHeader::decode(batch)?;
    let resting = parse_snapshot(snapshot, &header)?;
    if H::digest(snapshot) != header.prev_state_root {
        return Err(DecodeError::PreStateRootMismatch);
    }
    Ok(match_orders::<H>(
        &header,
        batch,
        resting,
        None,
        fee_mul_enabled,
        force_per_order_commit,
    ))
}

/// Validates everything about a snapshot except its digest and returns its orders.
fn parse_snapshot(snapshot: &[u8], next: &BatchHeader) -> Result<Vec<RefOrder>, DecodeError> {
    if snapshot.len() < 96 {
        return Err(DecodeError::TooShort);
    }
    let (head, records) = snapshot.split_at(96);
    if &head[..16] != b"CLOB_STATE_V1\0\0\0" || head[88] > 1 || head[89..].iter().any(|&b| b != 0) {
        return Err(DecodeError::InvalidSnapshot);
    }
    let base_tick = le_u32(&head[48..52]);
    if base_tick > MAX_BASE_TICK {
        return Err(DecodeError::BaseTickOverflow);
    }
    let active_orders = le_u32(&head[52..56]) as usize;
    if active_orders > MAX_ORDERS {
        return Err(DecodeError::InvalidSnapshot);
    }
    if records.len() != active_orders * 24 {
        return Err(DecodeError::LengthMismatch);
    }
    if base_tick != next.base_tick {
        return Err(DecodeError::SnapshotBaseTickMismatch);
    }
    if le_u64(&head[56..64]) != next.start_seq {
        return Err(DecodeError::SnapshotSeqMismatch);
    }

    let mut orders = Vec::with_capacity(active_orders);
    for (rank, rec) in records.as_chunks::<24>().0.iter().enumerate() {
        let order = RefOrder {
            side: match rec[0] {
                0 => Side::Bid,
                1 => Side::Ask,
                _ => return Err(DecodeError::InvalidSnapshot),
            },
            price_tick: le_u32(&rec[4..8]),
            order_id: le_u32(&rec[8..12]),
            trader_id: le_u32(&rec[12..16]),
            qty: le_u64(&rec[16..24]),
            arrival_rank: rank as u64 + 1,
            carried: true,
        };
        let valid = rec[1..4] == [0, 0, 0]
            && (base_tick..base_tick + NUM_TICKS as u32).contains(&order.price_tick)
            && (1..u32::MAX).contains(&order.order_id)
            && order.trader_id != 0
            && (1..=MAX_ORDER_QTY).contains(&order.qty);
        if !valid {
            return Err(DecodeError::InvalidSnapshot);
        }
        orders.push(order);
    }

    // `arrival_rank` follows the record order, so equal price levels sort as FIFO.
    let mut sorted = orders.clone();
    sorted.sort_by_key(|o| match o.side {
        Side::Bid => (0u8, u32::MAX - o.price_tick, o.arrival_rank),
        Side::Ask => (1u8, o.price_tick, o.arrival_rank),
    });
    if sorted != orders {
        return Err(DecodeError::SnapshotCanonicalOrder);
    }
    let ids: HashSet<u32> = orders.iter().map(|o| o.order_id).collect();
    if ids.len() != orders.len() {
        return Err(DecodeError::InvalidSnapshot);
    }
    let bids = orders.iter().filter(|o| o.side == Side::Bid);
    let asks = orders.iter().filter(|o| o.side == Side::Ask);
    if let (Some(bid), Some(ask)) = (
        bids.map(|o| o.price_tick).max(),
        asks.map(|o| o.price_tick).min(),
    ) {
        if bid >= ask {
            return Err(DecodeError::SnapshotCrossedBook);
        }
    }
    Ok(orders)
}

/// Matches every order of `raw_input` against `resting`.
fn match_orders<H: BatchHasher>(
    header: &BatchHeader,
    raw_input: &[u8],
    mut resting: Vec<RefOrder>,
    trusted_seed: Option<&[u8; 64]>,
    fee_mul_enabled: bool,
    force_per_order_commit: bool,
) -> ReferenceRun {
    let commit_mode = if force_per_order_commit || (header.flags & 1) != 0 {
        CommitMode::PerOrder
    } else {
        CommitMode::Batch
    };

    let effective_prev_root: [u8; 32] = match trusted_seed {
        None => header.prev_state_root,
        Some(seed) => {
            let mut h = H::new();
            h.update(b"CLOB_TSEED_V1\0\0\0");
            h.update(&header.prev_state_root);
            h.update(seed);
            h.finalize()
        }
    };

    let mut rolling_root = effective_prev_root;
    let mut fill_hasher = H::new();
    fill_hasher.update(b"CLOB_FILLS_V1\0\0\0");
    fill_hasher.update(&effective_prev_root);

    // Snapshot orders occupy ranks `1..=resting.len()`.
    let mut next_rank = resting.len() as u64;
    let mut carried_fills = 0u64;
    let mut carried_cancels = 0u64;
    let mut ending_seq = header.start_seq;
    let mut fill_count = 0u64;
    let mut reject_count = 0u64;
    let mut total_fee = 0u64;

    for i in 0..(header.order_count as usize) {
        let off = HEADER_BYTES + i * ORDER_BYTES;
        let cmd = decode_cmd_independent(&raw_input[off..off + ORDER_BYTES]);
        let mut reject_code = 0u8;

        match ending_seq.checked_add(1) {
            Some(expected) if cmd.seq == expected => {
                ending_seq = expected;
            }
            _ => {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::BadSequence as u8;
                if commit_mode == CommitMode::PerOrder {
                    rolling_root = ref_per_order_hash::<H>(
                        rolling_root,
                        &cmd,
                        &resting,
                        fill_count,
                        reject_count,
                        total_fee,
                        reject_code,
                    );
                }
                continue;
            }
        }

        if cmd.order_id == 0 || cmd.order_id == u32::MAX {
            reject_count = reject_count.saturating_add(1);
            reject_code = RejectReason::InvalidOrderId as u8;
        } else if cmd.trader_id == 0 {
            reject_count = reject_count.saturating_add(1);
            reject_code = RejectReason::InvalidTraderId as u8;
        } else if cmd.reserved != 0 {
            reject_count = reject_count.saturating_add(1);
            reject_code = RejectReason::InvalidField as u8;
        } else if cmd.kind_raw == 1 {
            // Cancel
            if let Some(pos) = resting.iter().position(|o| o.order_id == cmd.order_id) {
                if resting[pos].trader_id == cmd.trader_id {
                    carried_cancels += u64::from(resting.remove(pos).carried);
                } else {
                    reject_count = reject_count.saturating_add(1);
                    reject_code = RejectReason::UnauthorizedCancel as u8;
                }
            } else {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::OrderNotFound as u8;
            }
        } else if cmd.kind_raw == 0 {
            // Limit
            let side = match cmd.side_raw {
                0 => Some(Side::Bid),
                1 => Some(Side::Ask),
                _ => None,
            };
            let Some(side) = side else {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::InvalidField as u8;
                if commit_mode == CommitMode::PerOrder {
                    rolling_root = ref_per_order_hash::<H>(
                        rolling_root,
                        &cmd,
                        &resting,
                        fill_count,
                        reject_count,
                        total_fee,
                        reject_code,
                    );
                }
                continue;
            };
            if cmd.stp_raw > 1 {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::InvalidField as u8;
            } else if cmd.qty_lots == 0 || cmd.qty_lots > MAX_ORDER_QTY {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::QuantityOverflow as u8;
            } else if cmd.price_tick < header.base_tick
                || cmd.price_tick >= header.base_tick + (NUM_TICKS as u32)
            {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::PriceOutOfRange as u8;
            } else if resting.iter().any(|o| o.order_id == cmd.order_id) {
                reject_count = reject_count.saturating_add(1);
                reject_code = RejectReason::DuplicateOrderId as u8;
            } else {
                let mut remaining = cmd.qty_lots;
                let mut cancelled_by_stp = false;

                while remaining > 0 {
                    let best_pos = find_best_crossing(&resting, side, cmd.price_tick);
                    let Some(pos) = best_pos else {
                        break;
                    };
                    if resting[pos].trader_id == cmd.trader_id {
                        reject_count = reject_count.saturating_add(1);
                        reject_code = RejectReason::SelfTradePrevented as u8;
                        if cmd.stp_raw == 0 {
                            cancelled_by_stp = true;
                            break;
                        }
                        resting.remove(pos);
                        continue;
                    }

                    let maker = resting[pos];
                    let fill_qty = remaining.min(maker.qty);
                    let fee = if fee_mul_enabled {
                        let notional =
                            u128::from(fill_qty).saturating_mul(u128::from(maker.price_tick));
                        let scaled = notional.saturating_mul(u128::from(header.fee_bps)) >> 14;
                        u64::try_from(scaled).unwrap_or(u64::MAX)
                    } else {
                        0
                    };
                    fill_count = fill_count.saturating_add(1);
                    carried_fills += u64::from(maker.carried);
                    total_fee = total_fee.saturating_add(fee);

                    let mut rec = [0u8; 48];
                    rec[0..8].copy_from_slice(&cmd.seq.to_le_bytes());
                    rec[8..12].copy_from_slice(&maker.order_id.to_le_bytes());
                    rec[12..16].copy_from_slice(&cmd.order_id.to_le_bytes());
                    rec[16..20].copy_from_slice(&maker.trader_id.to_le_bytes());
                    rec[20..24].copy_from_slice(&cmd.trader_id.to_le_bytes());
                    rec[24..28].copy_from_slice(&maker.price_tick.to_le_bytes());
                    rec[32..40].copy_from_slice(&fill_qty.to_le_bytes());
                    rec[40..48].copy_from_slice(&fee.to_le_bytes());
                    fill_hasher.update(&rec);

                    remaining -= fill_qty;
                    if maker.qty == fill_qty {
                        resting.remove(pos);
                    } else {
                        resting[pos].qty -= fill_qty;
                    }
                }

                if remaining > 0 && !cancelled_by_stp {
                    if resting.len() >= MAX_ORDERS {
                        reject_count = reject_count.saturating_add(1);
                        reject_code = RejectReason::BookFull as u8;
                    } else {
                        next_rank += 1;
                        resting.push(RefOrder {
                            order_id: cmd.order_id,
                            trader_id: cmd.trader_id,
                            side,
                            price_tick: cmd.price_tick,
                            qty: remaining,
                            arrival_rank: next_rank,
                            carried: false,
                        });
                    }
                }
            }
        } else {
            reject_count = reject_count.saturating_add(1);
            reject_code = RejectReason::InvalidField as u8;
        }

        if commit_mode == CommitMode::PerOrder {
            rolling_root = ref_per_order_hash::<H>(
                rolling_root,
                &cmd,
                &resting,
                fill_count,
                reject_count,
                total_fee,
                reject_code,
            );
        }
    }

    let commit_anchor = match commit_mode {
        CommitMode::Batch => effective_prev_root,
        CommitMode::PerOrder => rolling_root,
    };

    let mut snapshot = Vec::with_capacity(96 + 24 * resting.len());
    let mut hdr = [0u8; 96];
    hdr[0..16].copy_from_slice(b"CLOB_STATE_V1\0\0\0");
    hdr[16..48].copy_from_slice(&commit_anchor);
    hdr[48..52].copy_from_slice(&header.base_tick.to_le_bytes());
    hdr[52..56].copy_from_slice(&(resting.len() as u32).to_le_bytes());
    hdr[56..64].copy_from_slice(&ending_seq.to_le_bytes());
    hdr[64..72].copy_from_slice(&fill_count.to_le_bytes());
    hdr[72..80].copy_from_slice(&reject_count.to_le_bytes());
    hdr[80..88].copy_from_slice(&total_fee.to_le_bytes());
    hdr[88] = commit_mode as u8;
    snapshot.extend_from_slice(&hdr);

    let mut bids: Vec<RefOrder> = resting
        .iter()
        .copied()
        .filter(|o| o.side == Side::Bid)
        .collect();
    bids.sort_by(|a, b| {
        b.price_tick
            .cmp(&a.price_tick)
            .then_with(|| a.arrival_rank.cmp(&b.arrival_rank))
    });
    for o in bids {
        let mut rec = [0u8; 24];
        rec[0] = Side::Bid as u8;
        rec[4..8].copy_from_slice(&o.price_tick.to_le_bytes());
        rec[8..12].copy_from_slice(&o.order_id.to_le_bytes());
        rec[12..16].copy_from_slice(&o.trader_id.to_le_bytes());
        rec[16..24].copy_from_slice(&o.qty.to_le_bytes());
        snapshot.extend_from_slice(&rec);
    }

    let mut asks: Vec<RefOrder> = resting
        .iter()
        .copied()
        .filter(|o| o.side == Side::Ask)
        .collect();
    asks.sort_by(|a, b| {
        a.price_tick
            .cmp(&b.price_tick)
            .then_with(|| a.arrival_rank.cmp(&b.arrival_rank))
    });
    for o in asks {
        let mut rec = [0u8; 24];
        rec[0] = Side::Ask as u8;
        rec[4..8].copy_from_slice(&o.price_tick.to_le_bytes());
        rec[8..12].copy_from_slice(&o.order_id.to_le_bytes());
        rec[12..16].copy_from_slice(&o.trader_id.to_le_bytes());
        rec[16..24].copy_from_slice(&o.qty.to_le_bytes());
        snapshot.extend_from_slice(&rec);
    }

    ReferenceRun {
        output: BatchOutput {
            state_root: H::digest(&snapshot),
            fill_digest: fill_hasher.finalize(),
            ending_seq,
            fill_count,
            reject_count,
            total_fee,
        },
        snapshot,
        carried_fills,
        carried_cancels,
    }
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("4 bytes"))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("8 bytes"))
}

fn find_best_crossing(
    resting: &[RefOrder],
    incoming_side: Side,
    incoming_price: u32,
) -> Option<usize> {
    let mut best: Option<(usize, u32, u64)> = None;
    for (idx, o) in resting.iter().enumerate() {
        match incoming_side {
            Side::Bid => {
                if o.side != Side::Ask || o.price_tick > incoming_price {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((_, bp, br)) => {
                        o.price_tick < bp || (o.price_tick == bp && o.arrival_rank < br)
                    }
                };
                if better {
                    best = Some((idx, o.price_tick, o.arrival_rank));
                }
            }
            Side::Ask => {
                if o.side != Side::Bid || o.price_tick < incoming_price {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((_, bp, br)) => {
                        o.price_tick > bp || (o.price_tick == bp && o.arrival_rank < br)
                    }
                };
                if better {
                    best = Some((idx, o.price_tick, o.arrival_rank));
                }
            }
        }
    }
    best.map(|(idx, _, _)| idx)
}

fn ref_per_order_hash<H: BatchHasher>(
    rolling_root: [u8; 32],
    cmd: &OrderCmd,
    resting: &[RefOrder],
    fill_count: u64,
    reject_count: u64,
    total_fee: u64,
    reject_code: u8,
) -> [u8; 32] {
    let best_bid = resting
        .iter()
        .filter(|o| o.side == Side::Bid)
        .map(|o| o.price_tick)
        .max()
        .unwrap_or(u32::MAX);
    let best_ask = resting
        .iter()
        .filter(|o| o.side == Side::Ask)
        .map(|o| o.price_tick)
        .min()
        .unwrap_or(u32::MAX);

    let mut buf = [0u8; 104];
    buf[0..16].copy_from_slice(b"CLOB_ORDER_V1\0\0\0");
    buf[16..48].copy_from_slice(&rolling_root);
    buf[48..56].copy_from_slice(&cmd.seq.to_le_bytes());
    buf[56..60].copy_from_slice(&cmd.order_id.to_le_bytes());
    buf[60..64].copy_from_slice(&best_bid.to_le_bytes());
    buf[64..68].copy_from_slice(&best_ask.to_le_bytes());
    buf[68..72].copy_from_slice(&(resting.len() as u32).to_le_bytes());
    buf[72..80].copy_from_slice(&fill_count.to_le_bytes());
    buf[80..88].copy_from_slice(&reject_count.to_le_bytes());
    buf[88..96].copy_from_slice(&total_fee.to_le_bytes());
    buf[96] = reject_code;
    H::digest(&buf)
}

fn decode_cmd_independent(slice: &[u8]) -> OrderCmd {
    OrderCmd {
        seq: u64::from_le_bytes(slice[0..8].try_into().expect("8 bytes")),
        order_id: u32::from_le_bytes(slice[8..12].try_into().expect("4 bytes")),
        trader_id: u32::from_le_bytes(slice[12..16].try_into().expect("4 bytes")),
        price_tick: u32::from_le_bytes(slice[16..20].try_into().expect("4 bytes")),
        kind_raw: slice[20],
        side_raw: slice[21],
        stp_raw: slice[22],
        reserved: slice[23],
        qty_lots: u64::from_le_bytes(slice[24..32].try_into().expect("8 bytes")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{encode_batch, generate_orders, Workload};
    use clob_core::{
        execute_batch_btreemap, execute_batch_slab, BatchHasher, BatchHeader, OrderCmd,
        PureKeccak256, Side, StpMode, WIRE_VERSION,
    };

    #[test]
    fn pure_keccak_matches_sha3_crate_across_lengths() {
        for len in [0usize, 1, 16, 32, 64, 135, 136, 137, 271, 272, 273, 1024] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let got = PureKeccak256::digest(&data);
            let want: [u8; 32] = Keccak256::digest(&data).into();
            assert_eq!(got, want, "mismatch at len={len}");
        }
    }

    #[test]
    fn pure_sha256_and_blake3_match_reference_crates_across_lengths() {
        use clob_core::{PureBlake3, PureSha256};
        use sha2::{Digest as _, Sha256};

        for len in [
            0usize, 1, 16, 32, 55, 56, 63, 64, 65, 127, 128, 129, 135, 136, 137, 1023, 1024, 1025,
            2047, 2048, 2049, 3072, 4096, 7777, 16385,
        ] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 131 + 37) & 0xff) as u8).collect();

            let sha_got = PureSha256::digest(&data);
            let sha_want: [u8; 32] = Sha256::digest(&data).into();
            assert_eq!(sha_got, sha_want, "PureSha256 mismatch at len={len}");

            let b3_got = PureBlake3::digest(&data);
            let b3_want: [u8; 32] = *blake3::hash(&data).as_bytes();
            assert_eq!(b3_got, b3_want, "PureBlake3 mismatch at len={len}");

            // Also test multi-chunk streaming updates with odd chunking.
            let mut sha_stream = PureSha256::new();
            let mut b3_stream = PureBlake3::new();
            for chunk in data.chunks(37) {
                sha_stream.update(chunk);
                b3_stream.update(chunk);
            }
            assert_eq!(
                sha_stream.finalize(),
                sha_want,
                "PureSha256 streaming mismatch at len={len}"
            );
            assert_eq!(
                b3_stream.finalize(),
                b3_want,
                "PureBlake3 streaming mismatch at len={len}"
            );
        }

        // Verify full CLOB batch differential parity across SHA-256 and BLAKE3.
        let orders = generate_orders(Workload::Balanced, 256, 0xC10B_0002);
        let header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: 10_000,
            order_count: orders.len() as u32,
            start_seq: 100,
            fee_bps: 30,
            prev_state_root: [0x11; 32],
        };
        let bytes = encode_batch(&header, &orders);

        let slab_sha = execute_batch_slab::<PureSha256>(&bytes, None).unwrap();
        let ref_sha = execute_reference_with_hasher::<PureSha256>(
            &bytes,
            None,
            clob_core::FEE_MUL_ENABLED,
            clob_core::PER_ORDER_COMMIT_FORCED,
        )
        .unwrap();
        assert_eq!(slab_sha, ref_sha);

        let slab_b3 = execute_batch_slab::<PureBlake3>(&bytes, None).unwrap();
        let ref_b3 = execute_reference_with_hasher::<PureBlake3>(
            &bytes,
            None,
            clob_core::FEE_MUL_ENABLED,
            clob_core::PER_ORDER_COMMIT_FORCED,
        )
        .unwrap();
        assert_eq!(slab_b3, ref_b3);
        assert_ne!(slab_sha.state_root, slab_b3.state_root);
    }

    #[test]
    fn differential_slab_btreemap_and_reference_match_all_workloads() {
        for workload in [Workload::Resting, Workload::Balanced, Workload::Sweeping] {
            for &n in &[8usize, 64, 256, 1024] {
                for &flags in &[0u16, clob_core::wire::FLAG_PER_ORDER_COMMIT] {
                    let orders = generate_orders(workload, n, 0xC10B_0001);
                    let header = BatchHeader {
                        version: WIRE_VERSION,
                        flags,
                        base_tick: 10_000,
                        order_count: orders.len() as u32,
                        start_seq: 100,
                        fee_bps: 30,
                        prev_state_root: [0x11; 32],
                    };
                    let bytes = encode_batch(&header, &orders);

                    let slab = execute_batch_slab::<PureKeccak256>(&bytes, None).unwrap();
                    let btree = execute_batch_btreemap::<PureKeccak256>(&bytes, None).unwrap();
                    let reference = execute_reference(
                        &bytes,
                        None,
                        clob_core::FEE_MUL_ENABLED,
                        clob_core::PER_ORDER_COMMIT_FORCED,
                    )
                    .unwrap();

                    assert_eq!(
                        slab, reference,
                        "slab vs ref mismatch ({workload:?}, n={n}, flags={flags})"
                    );
                    assert_eq!(
                        btree, reference,
                        "btree vs ref mismatch ({workload:?}, n={n}, flags={flags})"
                    );
                    assert_eq!(slab.ending_seq, 100 + n as u64);
                }
            }
        }
    }

    #[test]
    fn trusted_seed_changes_roots_deterministically() {
        let orders = generate_orders(Workload::Balanced, 64, 42);
        let header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: 10_000,
            order_count: orders.len() as u32,
            start_seq: 100,
            fee_bps: 0,
            prev_state_root: [0x22; 32],
        };
        let bytes = encode_batch(&header, &orders);
        let seed_a = [0xAA; 64];
        let seed_b = [0xBB; 64];

        let out_none = execute_batch_slab::<PureKeccak256>(&bytes, None).unwrap();
        let out_a = execute_batch_slab::<PureKeccak256>(&bytes, Some(&seed_a)).unwrap();
        let ref_a = execute_reference(
            &bytes,
            Some(&seed_a),
            clob_core::FEE_MUL_ENABLED,
            clob_core::PER_ORDER_COMMIT_FORCED,
        )
        .unwrap();
        let out_b = execute_batch_slab::<PureKeccak256>(&bytes, Some(&seed_b)).unwrap();

        assert_eq!(out_a, ref_a);
        assert_ne!(out_a.state_root, out_none.state_root);
        assert_ne!(out_a.state_root, out_b.state_root);
        assert_ne!(out_a.fill_digest, out_b.fill_digest);
    }

    #[test]
    fn model_check_omitted_order_breaks_outputs_and_sequence() {
        let orders = generate_orders(Workload::Balanced, 32, 7);
        let header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: 10_000,
            order_count: orders.len() as u32,
            start_seq: 100,
            fee_bps: 0,
            prev_state_root: [0x33; 32],
        };
        let full_bytes = encode_batch(&header, &orders);
        let full_out = execute_batch_slab::<PureKeccak256>(&full_bytes, None).unwrap();
        assert_eq!(full_out.ending_seq, 132);

        // Case 1: Omit order #10 while preserving original seq numbers (sequence gap!).
        let mut omitted_gap = orders.clone();
        omitted_gap.remove(10);
        let gap_header = BatchHeader {
            order_count: omitted_gap.len() as u32,
            ..header
        };
        let gap_bytes = encode_batch(&gap_header, &omitted_gap);
        let gap_out = execute_batch_slab::<PureKeccak256>(&gap_bytes, None).unwrap();
        let gap_ref = execute_reference(
            &gap_bytes,
            None,
            clob_core::FEE_MUL_ENABLED,
            clob_core::PER_ORDER_COMMIT_FORCED,
        )
        .unwrap();
        assert_eq!(gap_out, gap_ref);
        assert_eq!(gap_out.ending_seq, 110);
        assert_ne!(gap_out.state_root, full_out.state_root);
        assert_ne!(gap_out.ending_seq, full_out.ending_seq);
        assert!(gap_out.reject_count > full_out.reject_count);

        // Case 2: Omit order #10 and renumber sequences densely (shorter batch).
        let mut omitted_dense = orders;
        omitted_dense.remove(10);
        for (idx, cmd) in omitted_dense.iter_mut().enumerate() {
            cmd.seq = 100 + (idx as u64) + 1;
        }
        let dense_header = BatchHeader {
            order_count: omitted_dense.len() as u32,
            ..header
        };
        let dense_bytes = encode_batch(&dense_header, &omitted_dense);
        let dense_out = execute_batch_slab::<PureKeccak256>(&dense_bytes, None).unwrap();
        assert_eq!(dense_out.ending_seq, 131);
        assert_ne!(dense_out.state_root, full_out.state_root);
        assert_ne!(dense_out.ending_seq, full_out.ending_seq);
    }

    #[test]
    fn model_check_valid_self_trade_prevention_and_overflow_guards() {
        let orders = vec![
            // Trader 1 rests Ask at 10_100 qty 50
            OrderCmd::limit(1, 1, 1, Side::Ask, 10_100, 50, StpMode::CancelIncoming),
            // Trader 1 sends crossing Bid with CancelIncoming STP -> rejected, resting ask preserved!
            OrderCmd::limit(2, 2, 1, Side::Bid, 10_105, 30, StpMode::CancelIncoming),
            // Trader 2 crosses Trader 1's preserved Ask -> fills 50!
            OrderCmd::limit(3, 3, 2, Side::Bid, 10_100, 50, StpMode::CancelIncoming),
            // Trader 3 rests Bid at 10_090 qty 40
            OrderCmd::limit(4, 4, 3, Side::Bid, 10_090, 40, StpMode::CancelResting),
            // Trader 3 sends crossing Ask with CancelResting STP -> cancels resting bid, rests ask qty 25!
            OrderCmd::limit(5, 5, 3, Side::Ask, 10_085, 25, StpMode::CancelResting),
            // Overflow qty (> MAX_ORDER_QTY) -> cleanly rejected without panic
            OrderCmd::limit(
                6,
                6,
                4,
                Side::Bid,
                10_085,
                MAX_ORDER_QTY + 1,
                StpMode::CancelIncoming,
            ),
            // Price out of range -> cleanly rejected without panic
            OrderCmd::limit(7, 7, 4, Side::Bid, 9_999, 10, StpMode::CancelIncoming),
            // Unauthorized cancel by wrong trader -> rejected
            OrderCmd::cancel(8, 5, 99),
            // Authorized cancel by Trader 3 -> cancels order 5
            OrderCmd::cancel(9, 5, 3),
        ];
        let header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: 10_000,
            order_count: orders.len() as u32,
            start_seq: 0,
            fee_bps: 0,
            prev_state_root: [0x44; 32],
        };
        let bytes = encode_batch(&header, &orders);
        let slab = execute_batch_slab::<PureKeccak256>(&bytes, None).unwrap();
        let btree = execute_batch_btreemap::<PureKeccak256>(&bytes, None).unwrap();
        let reference = execute_reference(
            &bytes,
            None,
            clob_core::FEE_MUL_ENABLED,
            clob_core::PER_ORDER_COMMIT_FORCED,
        )
        .unwrap();

        assert_eq!(slab, reference);
        assert_eq!(btree, reference);
        assert_eq!(slab.ending_seq, 9);
        assert_eq!(slab.fill_count, 1);
        // Rejects: #2 (STP CancelIncoming), #5 (STP CancelResting), #6 (Overflow), #7 (PriceOutOfRange), #8 (UnauthorizedCancel)
        assert_eq!(slab.reject_count, 5);
    }

    #[test]
    fn reference_and_books_reject_a_header_that_claims_more_orders_than_supplied() {
        use clob_core::{BTreeBook, DecodeError, SlabBook};

        let orders = generate_orders(Workload::Balanced, 2, 3);
        let header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: 10_000,
            order_count: 2,
            start_seq: 100,
            fee_bps: 0,
            prev_state_root: [0x66; 32],
        };
        let bytes = encode_batch(&header, &orders);
        let short = &bytes[..HEADER_BYTES + ORDER_BYTES];

        let mut slab = SlabBook::new(header.base_tick);
        let mut btree = BTreeBook::new(header.base_tick);
        assert_eq!(
            slab.execute_batch::<PureKeccak256>(&header, short, None),
            Err(DecodeError::LengthMismatch)
        );
        assert_eq!(
            btree.execute_batch::<PureKeccak256>(&header, short, None),
            Err(DecodeError::LengthMismatch)
        );
        assert_eq!(slab.active_orders(), 0);
        assert_eq!(btree.active_orders(), 0);
        assert_eq!(
            execute_reference(short, None, false, false),
            Err(DecodeError::LengthMismatch)
        );
    }

    #[test]
    fn total_fee_saturates_identically_across_reference_and_books() {
        use clob_core::{MAX_BASE_TICK, MAX_FEE_BPS, MAX_PRICE_TICK};

        // Every ask/bid pair is one maximum-notional fill charged the full `2^60 - 2^40` fee.
        for (pairs, want) in [(16u32, u64::MAX - (1 << 44) + 1), (17, u64::MAX)] {
            let orders: Vec<OrderCmd> = (1..=2 * pairs)
                .map(|id| {
                    let (trader, side) = if id % 2 == 1 {
                        (1, Side::Ask)
                    } else {
                        (2, Side::Bid)
                    };
                    OrderCmd::limit(
                        u64::from(id),
                        id,
                        trader,
                        side,
                        MAX_PRICE_TICK,
                        MAX_ORDER_QTY,
                        StpMode::CancelIncoming,
                    )
                })
                .collect();
            let header = BatchHeader {
                version: WIRE_VERSION,
                flags: 0,
                base_tick: MAX_BASE_TICK,
                order_count: orders.len() as u32,
                start_seq: 0,
                fee_bps: MAX_FEE_BPS,
                prev_state_root: [0x55; 32],
            };
            let bytes = encode_batch(&header, &orders);
            let reference =
                execute_reference(&bytes, None, true, clob_core::PER_ORDER_COMMIT_FORCED).unwrap();
            assert_eq!(reference.fill_count, u64::from(pairs));
            assert_eq!(reference.reject_count, 0);
            assert_eq!(reference.total_fee, want, "pairs={pairs}");
            if clob_core::FEE_MUL_ENABLED {
                assert_eq!(
                    execute_batch_slab::<PureKeccak256>(&bytes, None).unwrap(),
                    reference
                );
                assert_eq!(
                    execute_batch_btreemap::<PureKeccak256>(&bytes, None).unwrap(),
                    reference
                );
            }
        }
    }

    #[test]
    fn fee_mul_reference_exact_at_high_notional_and_max_valid_tick_qty() {
        use clob_core::{MAX_BASE_TICK, MAX_FEE_BPS, MAX_PRICE_TICK};

        // High-notional boundary check: qty = 2^40, tick = 10_000, fee_bps = 16_384.
        let boundary_orders = vec![
            OrderCmd::limit(
                1,
                1,
                1,
                Side::Ask,
                10_000,
                MAX_ORDER_QTY,
                StpMode::CancelIncoming,
            ),
            OrderCmd::limit(
                2,
                2,
                2,
                Side::Bid,
                10_000,
                MAX_ORDER_QTY,
                StpMode::CancelIncoming,
            ),
        ];
        let boundary_header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: 10_000,
            order_count: 2,
            start_seq: 0,
            fee_bps: MAX_FEE_BPS,
            prev_state_root: [0x55; 32],
        };
        let boundary_bytes = encode_batch(&boundary_header, &boundary_orders);
        let ref_boundary = execute_reference(
            &boundary_bytes,
            None,
            true,
            clob_core::PER_ORDER_COMMIT_FORCED,
        )
        .unwrap();
        assert_eq!(ref_boundary.fill_count, 1);
        assert_eq!(ref_boundary.reject_count, 0);
        assert_eq!(ref_boundary.total_fee, 10_995_116_277_760_000);
        if clob_core::FEE_MUL_ENABLED {
            assert_eq!(
                execute_batch_slab::<PureKeccak256>(&boundary_bytes, None).unwrap(),
                ref_boundary
            );
            assert_eq!(
                execute_batch_btreemap::<PureKeccak256>(&boundary_bytes, None).unwrap(),
                ref_boundary
            );
        }

        // Max valid (tick, qty, fee_bps): tick = MAX_PRICE_TICK (2^20 - 1), qty = 2^40, fee_bps = 16_384.
        let max_orders = vec![
            OrderCmd::limit(
                1,
                1,
                1,
                Side::Ask,
                MAX_PRICE_TICK,
                MAX_ORDER_QTY,
                StpMode::CancelIncoming,
            ),
            OrderCmd::limit(
                2,
                2,
                2,
                Side::Bid,
                MAX_PRICE_TICK,
                MAX_ORDER_QTY,
                StpMode::CancelIncoming,
            ),
        ];
        let max_header = BatchHeader {
            version: WIRE_VERSION,
            flags: 0,
            base_tick: MAX_BASE_TICK,
            order_count: 2,
            start_seq: 0,
            fee_bps: MAX_FEE_BPS,
            prev_state_root: [0x55; 32],
        };
        let max_bytes = encode_batch(&max_header, &max_orders);
        let ref_max =
            execute_reference(&max_bytes, None, true, clob_core::PER_ORDER_COMMIT_FORCED).unwrap();
        assert_eq!(ref_max.fill_count, 1);
        assert_eq!(ref_max.reject_count, 0);
        assert_eq!(ref_max.total_fee, 1_152_920_405_095_219_200);
        if clob_core::FEE_MUL_ENABLED {
            assert_eq!(
                execute_batch_slab::<PureKeccak256>(&max_bytes, None).unwrap(),
                ref_max
            );
            assert_eq!(
                execute_batch_btreemap::<PureKeccak256>(&max_bytes, None).unwrap(),
                ref_max
            );
        }
    }
}
