//! `alloc::collections::BTreeMap` CLOB ablation backend.
//!
//! Implements the exact same matching, STP, overflow, and commitment semantics as [`crate::SlabBook`]
//! using heap-allocated `BTreeMap` + `VecDeque` structures for direct cycle-count and memory
//! comparison against the flat-slab engine on identical order flow.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::hash::BatchHasher;
use crate::slab::{
    commit_per_order, derive_effective_root, encode_resting_order, MAX_ORDERS, NUM_TICKS,
};
use crate::warm::{load_snapshot, WarmBook};
use crate::wire::{
    BatchHeader, BatchOutput, CommitMode, OrderCmd, RejectReason, Side, SnapshotOrder,
    MAX_ORDER_QTY,
};
use crate::{compute_fill_fee, DecodeError, FillRecord};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RestingOrder {
    order_id: u32,
    trader_id: u32,
    qty: u64,
}

pub struct BTreeBook {
    base_tick: u32,
    bids: BTreeMap<u32, VecDeque<RestingOrder>>,
    asks: BTreeMap<u32, VecDeque<RestingOrder>>,
    order_index: BTreeMap<u32, (Side, u32)>,
}

impl BTreeBook {
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    pub fn new(base_tick: u32) -> Self {
        Self {
            base_tick,
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            order_index: BTreeMap::new(),
        }
    }

    /// Rebuilds the book that `snapshot` describes, with the same checks as
    /// [`crate::SlabBook::from_snapshot`].
    pub fn from_snapshot<H: BatchHasher>(
        header: &BatchHeader,
        snapshot: &[u8],
    ) -> Result<Self, DecodeError> {
        let mut book = Self::new(header.base_tick);
        load_snapshot::<H, Self>(&mut book, header, snapshot)?;
        Ok(book)
    }

    pub fn active_orders(&self) -> usize {
        self.order_index.len()
    }

    fn best_bid_tick(&self) -> Option<u32> {
        self.bids.keys().next_back().copied()
    }

    fn best_ask_tick(&self) -> Option<u32> {
        self.asks.keys().next().copied()
    }

    /// Executes every order in `raw_input` against this book.
    ///
    /// `raw_input` must be the exact canonical batch described by `header`. The length is checked
    /// before any hashing or book mutation, so an `Err` leaves the book unchanged.
    pub fn execute_batch<H: BatchHasher>(
        &mut self,
        header: &BatchHeader,
        raw_input: &[u8],
        trusted_seed: Option<&[u8; 64]>,
    ) -> Result<BatchOutput, DecodeError> {
        self.execute_batch_tapped::<H>(header, raw_input, trusted_seed, |_| {})
    }

    /// Like [`Self::execute_batch`], but also returns the canonical snapshot of the resulting
    /// book, the exact byte stream hashed into `state_root`.
    pub fn execute_batch_and_snapshot<H: BatchHasher>(
        &mut self,
        header: &BatchHeader,
        raw_input: &[u8],
        trusted_seed: Option<&[u8; 64]>,
    ) -> Result<(BatchOutput, Vec<u8>), DecodeError> {
        let mut snapshot = Vec::new();
        let output = self.execute_batch_tapped::<H>(header, raw_input, trusted_seed, |bytes| {
            snapshot.extend_from_slice(bytes);
        })?;
        Ok((output, snapshot))
    }

    /// Executes a batch and passes every chunk hashed into `state_root` to `tap` as well.
    fn execute_batch_tapped<H: BatchHasher>(
        &mut self,
        header: &BatchHeader,
        raw_input: &[u8],
        trusted_seed: Option<&[u8; 64]>,
        tap: impl FnMut(&[u8]),
    ) -> Result<BatchOutput, DecodeError> {
        if BatchHeader::expected_batch_len(header.order_count) != Some(raw_input.len()) {
            return Err(DecodeError::LengthMismatch);
        }

        let effective_prev_root = derive_effective_root::<H>(header.prev_state_root, trusted_seed);
        let commit_mode = header.commit_mode();
        let mut rolling_root = effective_prev_root;

        let mut fill_hasher = H::new();
        fill_hasher.update(b"CLOB_FILLS_V1\0\0\0");
        fill_hasher.update(&effective_prev_root);

        let mut ending_seq = header.start_seq;
        let mut fill_count = 0u64;
        let mut reject_count = 0u64;
        let mut total_fee = 0u64;

        let count = header.order_count as usize;
        for i in 0..count {
            let cmd = OrderCmd::decode_at(raw_input, i);
            let mut reject_code = 0u8;

            let seq_ok = match ending_seq.checked_add(1) {
                Some(expected) if cmd.seq == expected => {
                    ending_seq = expected;
                    true
                }
                _ => {
                    reject_count = reject_count.saturating_add(1);
                    reject_code = RejectReason::BadSequence as u8;
                    false
                }
            };

            if seq_ok {
                reject_code = self.apply_cmd::<H>(
                    header,
                    &cmd,
                    &mut fill_hasher,
                    &mut fill_count,
                    &mut reject_count,
                    &mut total_fee,
                );
            }

            if commit_mode == CommitMode::PerOrder {
                rolling_root = commit_per_order::<H>(
                    rolling_root,
                    cmd.seq,
                    cmd.order_id,
                    self.best_bid_tick().unwrap_or(u32::MAX),
                    self.best_ask_tick().unwrap_or(u32::MAX),
                    self.order_index.len() as u32,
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
        let state_root = self.compute_state_root::<H>(
            commit_anchor,
            commit_mode,
            ending_seq,
            fill_count,
            reject_count,
            total_fee,
            tap,
        );
        let fill_digest = fill_hasher.finalize();

        Ok(BatchOutput {
            state_root,
            fill_digest,
            ending_seq,
            fill_count,
            reject_count,
            total_fee,
        })
    }

    fn apply_cmd<H: BatchHasher>(
        &mut self,
        header: &BatchHeader,
        cmd: &OrderCmd,
        fill_hasher: &mut H,
        fill_count: &mut u64,
        reject_count: &mut u64,
        total_fee: &mut u64,
    ) -> u8 {
        if cmd.order_id == 0 || cmd.order_id == u32::MAX {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::InvalidOrderId as u8;
        }
        if cmd.trader_id == 0 {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::InvalidTraderId as u8;
        }
        if cmd.reserved != 0 {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::InvalidField as u8;
        }

        match cmd.kind_raw {
            0 => self.apply_limit::<H>(
                header,
                cmd,
                fill_hasher,
                fill_count,
                reject_count,
                total_fee,
            ),
            1 => self.apply_cancel(cmd, reject_count),
            _ => {
                *reject_count = reject_count.saturating_add(1);
                RejectReason::InvalidField as u8
            }
        }
    }

    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    fn apply_cancel(&mut self, cmd: &OrderCmd, reject_count: &mut u64) -> u8 {
        let Some(&(side, price_tick)) = self.order_index.get(&cmd.order_id) else {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::OrderNotFound as u8;
        };
        let book = match side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let mut remove_level = false;
        if let Some(queue) = book.get_mut(&price_tick) {
            if let Some(pos) = queue.iter().position(|o| o.order_id == cmd.order_id) {
                if queue[pos].trader_id != cmd.trader_id {
                    *reject_count = reject_count.saturating_add(1);
                    return RejectReason::UnauthorizedCancel as u8;
                }
                queue.remove(pos);
                remove_level = queue.is_empty();
            }
        }
        if remove_level {
            book.remove(&price_tick);
        }
        self.order_index.remove(&cmd.order_id);
        0
    }

    #[cfg_attr(feature = "opt-size-cold", optimize(speed))]
    fn apply_limit<H: BatchHasher>(
        &mut self,
        header: &BatchHeader,
        cmd: &OrderCmd,
        fill_hasher: &mut H,
        fill_count: &mut u64,
        reject_count: &mut u64,
        total_fee: &mut u64,
    ) -> u8 {
        let side = match cmd.side_raw {
            0 => Side::Bid,
            1 => Side::Ask,
            _ => {
                *reject_count = reject_count.saturating_add(1);
                return RejectReason::InvalidField as u8;
            }
        };
        if cmd.stp_raw > 1 {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::InvalidField as u8;
        }
        if cmd.qty_lots == 0 || cmd.qty_lots > MAX_ORDER_QTY {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::QuantityOverflow as u8;
        }
        let Some(rel_tick) = cmd.price_tick.checked_sub(self.base_tick) else {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::PriceOutOfRange as u8;
        };
        if rel_tick >= (NUM_TICKS as u32) {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::PriceOutOfRange as u8;
        }
        if self.order_index.contains_key(&cmd.order_id) {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::DuplicateOrderId as u8;
        }

        let mut remaining = cmd.qty_lots;
        let mut cancelled_by_stp = false;
        let mut last_reject = 0u8;

        while remaining > 0 {
            let best_opp = match side {
                Side::Bid => match self.best_ask_tick() {
                    Some(ask) if ask <= cmd.price_tick => ask,
                    _ => break,
                },
                Side::Ask => match self.best_bid_tick() {
                    Some(bid) if bid >= cmd.price_tick => bid,
                    _ => break,
                },
            };

            let opp_book = match side {
                Side::Bid => &mut self.asks,
                Side::Ask => &mut self.bids,
            };
            let Some(queue) = opp_book.get_mut(&best_opp) else {
                break;
            };
            let Some(front) = queue.front_mut() else {
                opp_book.remove(&best_opp);
                continue;
            };

            if front.trader_id == cmd.trader_id {
                *reject_count = reject_count.saturating_add(1);
                last_reject = RejectReason::SelfTradePrevented as u8;
                if cmd.stp_raw == 0 {
                    cancelled_by_stp = true;
                    break;
                }
                let removed = queue.pop_front();
                if queue.is_empty() {
                    opp_book.remove(&best_opp);
                }
                if let Some(r) = removed {
                    self.order_index.remove(&r.order_id);
                }
                continue;
            }

            let fill_qty = remaining.min(front.qty);
            let fee = compute_fill_fee(fill_qty, best_opp, header.fee_bps);
            *fill_count = fill_count.saturating_add(1);
            *total_fee = total_fee.saturating_add(fee);

            let rec = FillRecord {
                seq: cmd.seq,
                maker_order_id: front.order_id,
                taker_order_id: cmd.order_id,
                maker_trader_id: front.trader_id,
                taker_trader_id: cmd.trader_id,
                exec_price: best_opp,
                fill_qty,
                fee,
            };
            fill_hasher.update(&rec.to_le_bytes());

            remaining -= fill_qty;
            front.qty -= fill_qty;
            if front.qty == 0 {
                let filled = queue.pop_front();
                if queue.is_empty() {
                    opp_book.remove(&best_opp);
                }
                if let Some(f) = filled {
                    self.order_index.remove(&f.order_id);
                }
            }
        }

        if remaining > 0 && !cancelled_by_stp {
            if self.order_index.len() >= MAX_ORDERS {
                *reject_count = reject_count.saturating_add(1);
                return RejectReason::BookFull as u8;
            }
            let book = match side {
                Side::Bid => &mut self.bids,
                Side::Ask => &mut self.asks,
            };
            book.entry(cmd.price_tick)
                .or_default()
                .push_back(RestingOrder {
                    order_id: cmd.order_id,
                    trader_id: cmd.trader_id,
                    qty: remaining,
                });
            self.order_index
                .insert(cmd.order_id, (side, cmd.price_tick));
        }

        last_reject
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    fn compute_state_root<H: BatchHasher>(
        &self,
        commit_anchor: [u8; 32],
        commit_mode: CommitMode,
        ending_seq: u64,
        fill_count: u64,
        reject_count: u64,
        total_fee: u64,
        mut tap: impl FnMut(&[u8]),
    ) -> [u8; 32] {
        let mut h = H::new();
        let mut hdr = [0u8; 96];
        hdr[0..16].copy_from_slice(b"CLOB_STATE_V1\0\0\0");
        hdr[16..48].copy_from_slice(&commit_anchor);
        hdr[48..52].copy_from_slice(&self.base_tick.to_le_bytes());
        hdr[52..56].copy_from_slice(&(self.order_index.len() as u32).to_le_bytes());
        hdr[56..64].copy_from_slice(&ending_seq.to_le_bytes());
        hdr[64..72].copy_from_slice(&fill_count.to_le_bytes());
        hdr[72..80].copy_from_slice(&reject_count.to_le_bytes());
        hdr[80..88].copy_from_slice(&total_fee.to_le_bytes());
        hdr[88] = commit_mode as u8;
        h.update(&hdr);
        tap(&hdr);

        for (&price_tick, queue) in self.bids.iter().rev() {
            for order in queue {
                let rec = encode_resting_order(
                    Side::Bid as u8,
                    price_tick,
                    order.order_id,
                    order.trader_id,
                    order.qty,
                );
                h.update(&rec);
                tap(&rec);
            }
        }
        for (&price_tick, queue) in &self.asks {
            for order in queue {
                let rec = encode_resting_order(
                    Side::Ask as u8,
                    price_tick,
                    order.order_id,
                    order.trader_id,
                    order.qty,
                );
                h.update(&rec);
                tap(&rec);
            }
        }
        h.finalize()
    }
}

impl WarmBook for BTreeBook {
    fn contains_order(&self, order_id: u32) -> bool {
        self.order_index.contains_key(&order_id)
    }

    fn rest_order(&mut self, order: &SnapshotOrder, _tick_idx: u16) -> bool {
        let book = match order.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        book.entry(order.price_tick)
            .or_default()
            .push_back(RestingOrder {
                order_id: order.order_id,
                trader_id: order.trader_id,
                qty: order.qty,
            });
        self.order_index
            .insert(order.order_id, (order.side, order.price_tick));
        true
    }

    fn is_crossed(&self) -> bool {
        matches!((self.best_bid_tick(), self.best_ask_tick()), (Some(bid), Some(ask)) if bid >= ask)
    }
}
