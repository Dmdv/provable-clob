//! 100% synthetic, deterministic, public order-flow generators.
//!
//! Three canonical workloads:
//! - [`Workload::Resting`]: deep liquidity build across non-crossing bid/ask ticks + occasional cancels
//!   (stresses storage/book footprint & state-root commitment).
//! - [`Workload::Balanced`]: synthetic deterministic interleaved makers, takers, partial fills, cancels, and STP collisions
//!   (primary benchmark workload for ablations).
//! - [`Workload::Sweeping`]: builds book depth then sweeps multiple price levels aggressively
//!   (stresses multi-level FIFO matching & fill digest generation).

use clob_core::wire::{
    BatchHeader, OrderCmd, Side, StpMode, WarmInput, HEADER_BYTES, ORDER_BYTES, WARM_HEADER_BYTES,
};

pub const DEFAULT_BASE_TICK: u32 = 10_000;
const MID_OFFSET: u32 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    Resting,
    Balanced,
    Sweeping,
}

impl Workload {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resting => "resting",
            Self::Balanced => "balanced",
            Self::Sweeping => "sweeping",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "resting" => Some(Self::Resting),
            "balanced" => Some(Self::Balanced),
            "sweeping" => Some(Self::Sweeping),
            _ => None,
        }
    }
}

/// Deterministic splitmix64 PRNG (zero external RNG dependencies, identical across platforms).
#[derive(Clone, Copy, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_range(&mut self, bound: u32) -> u32 {
        (self.next_u64() % u64::from(bound)) as u32
    }
}

/// Generate `n` synthetic deterministic commands starting at sequence `start_seq + 1`.
pub fn generate_orders_from_seq(
    workload: Workload,
    n: usize,
    seed: u64,
    base_tick: u32,
    start_seq: u64,
) -> Vec<OrderCmd> {
    let mut rng = SplitMix64(seed ^ ((workload as u64) << 56));
    let mut orders = Vec::with_capacity(n);
    let mut live_candidates: Vec<(u32, u32)> = Vec::new(); // (order_id, trader_id)

    for i in 0..n {
        let seq = start_seq + (i as u64) + 1;
        let order_id = (i as u32) + 1;
        let trader_id = 1 + rng.next_range(16);
        let qty = 10 + u64::from(rng.next_range(90));

        let cmd = match workload {
            Workload::Resting => {
                // Non-crossing quotes: bids in [0..120], asks in [136..255], ~10% cancels.
                if !live_candidates.is_empty() && (i % 10 == 9) {
                    let pick = (rng.next_u64() as usize) % live_candidates.len();
                    let (cid, ctrader) = live_candidates.swap_remove(pick);
                    OrderCmd::cancel(seq, cid, ctrader)
                } else {
                    let side = if (i & 1) == 0 { Side::Bid } else { Side::Ask };
                    let offset = match side {
                        Side::Bid => rng.next_range(120),
                        Side::Ask => 136 + rng.next_range(120),
                    };
                    live_candidates.push((order_id, trader_id));
                    OrderCmd::limit(
                        seq,
                        order_id,
                        trader_id,
                        side,
                        base_tick + offset,
                        qty,
                        StpMode::CancelIncoming,
                    )
                }
            }
            Workload::Balanced => {
                // Interleaved makers around mid ± 24, crossing takers, ~12% cancels, ~6% STP triggers.
                let roll = rng.next_range(100);
                if !live_candidates.is_empty() && roll < 12 {
                    let pick = (rng.next_u64() as usize) % live_candidates.len();
                    let (cid, ctrader) = live_candidates.swap_remove(pick);
                    OrderCmd::cancel(seq, cid, ctrader)
                } else {
                    let side = if (rng.next_u64() & 1) == 0 {
                        Side::Bid
                    } else {
                        Side::Ask
                    };
                    let aggressive = roll >= 55;
                    let offset = match (side, aggressive) {
                        (Side::Bid, false) => MID_OFFSET - 1 - rng.next_range(24),
                        (Side::Ask, false) => MID_OFFSET + 1 + rng.next_range(24),
                        (Side::Bid, true) => MID_OFFSET + rng.next_range(12),
                        (Side::Ask, true) => MID_OFFSET - rng.next_range(12),
                    };
                    let stp = if (roll & 1) == 0 {
                        StpMode::CancelIncoming
                    } else {
                        StpMode::CancelResting
                    };
                    live_candidates.push((order_id, trader_id));
                    OrderCmd::limit(seq, order_id, trader_id, side, base_tick + offset, qty, stp)
                }
            }
            Workload::Sweeping => {
                // 3 resting makers followed by 1 deep multi-level sweep taker.
                if (i & 3) == 3 {
                    let side = if ((i >> 2) & 1) == 0 {
                        Side::Bid
                    } else {
                        Side::Ask
                    };
                    let offset = match side {
                        Side::Bid => MID_OFFSET + 32,
                        Side::Ask => MID_OFFSET - 32,
                    };
                    let sweep_qty = 180 + u64::from(rng.next_range(220));
                    OrderCmd::limit(
                        seq,
                        order_id,
                        trader_id,
                        side,
                        base_tick + offset,
                        sweep_qty,
                        StpMode::CancelResting,
                    )
                } else {
                    let side = if (i & 1) == 0 { Side::Bid } else { Side::Ask };
                    let offset = match side {
                        Side::Bid => MID_OFFSET - 1 - rng.next_range(30),
                        Side::Ask => MID_OFFSET + 1 + rng.next_range(30),
                    };
                    OrderCmd::limit(
                        seq,
                        order_id,
                        trader_id,
                        side,
                        base_tick + offset,
                        20 + u64::from(rng.next_range(40)),
                        StpMode::CancelIncoming,
                    )
                }
            }
        };
        orders.push(cmd);
    }

    orders
}

/// Convenience helper using default `base_tick = 10_000` and `start_seq = 100`.
pub fn generate_orders(workload: Workload, n: usize, seed: u64) -> Vec<OrderCmd> {
    generate_orders_from_seq(workload, n, seed, DEFAULT_BASE_TICK, 100)
}

/// Two consecutive batches of one synthetic order stream: `warmup` commands, then `n` more.
///
/// Sequence numbers and order IDs continue across the split, so the second batch fills and cancels
/// orders that the first one left resting. The first batch equals
/// [`generate_orders_from_seq`] for `warmup` commands.
pub fn generate_chain_orders(
    workload: Workload,
    warmup: usize,
    n: usize,
    seed: u64,
    base_tick: u32,
) -> (Vec<OrderCmd>, Vec<OrderCmd>) {
    let mut first = generate_orders_from_seq(workload, warmup + n, seed, base_tick, 0);
    let second = first.split_off(warmup);
    (first, second)
}

/// Frame a book snapshot and the batch that continues it as one `CLBW` warm input.
pub fn encode_warm_input(snapshot: &[u8], batch: &[u8]) -> Vec<u8> {
    let snapshot_len = u32::try_from(snapshot.len()).expect("snapshot length fits u32");
    let batch_len = u32::try_from(batch.len()).expect("batch length fits u32");
    let mut out = Vec::with_capacity(WARM_HEADER_BYTES + snapshot.len() + batch.len());
    out.extend_from_slice(&WarmInput::encode_header(snapshot_len, batch_len));
    out.extend_from_slice(snapshot);
    out.extend_from_slice(batch);
    out
}

/// Serialize `BatchHeader` + `OrderCmd` slice into exact fixed-stride wire bytes.
pub fn encode_batch(header: &BatchHeader, orders: &[OrderCmd]) -> Vec<u8> {
    assert_eq!(header.order_count as usize, orders.len());
    let mut out = Vec::with_capacity(HEADER_BYTES + orders.len() * ORDER_BYTES);
    out.extend_from_slice(&header.encode());
    for cmd in orders {
        out.extend_from_slice(&cmd.encode());
    }
    out
}

/// Encode a byte slice in Jolt's Postcard `&[u8]` input format (`varint(len) || bytes`).
pub fn encode_jolt_postcard_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 5);
    let mut n = payload.len();
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
    out.extend_from_slice(payload);
    out
}
