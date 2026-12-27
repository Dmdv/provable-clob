//! Flat bounded slab CLOB matching engine (`#![no_std]`, zero heap allocation, `mul=0, div_rem=0`).
//!
//! All tables are fixed power-of-two sizes with power-of-two element strides:
//! - `OrderNode`: 32 bytes (`1 << 5`), capacity `1024` (`1 << 10`)
//! - `PriceLevel`: 8 bytes (`1 << 3`), `256` ticks (`1 << 8`)
//! - `IdSlot`: 8 bytes (`1 << 3`), `2048` open-addressed slots (`1 << 11`)
//!
//! Handles use 1-based indexing (`0 == NONE`, valid handles `1..=1024`) so the entire
//! `SlabBook` initializes with a single zero-fill (`memset`).

use crate::hash::BatchHasher;
use crate::warm::{load_snapshot, WarmBook};
use crate::wire::{
    BatchHeader, BatchOutput, CommitMode, OrderCmd, RejectReason, Side, SnapshotOrder,
    MAX_ORDER_QTY, MAX_SNAPSHOT_BYTES,
};
use crate::{compute_fill_fee, DecodeError, FillRecord};

pub const MAX_ORDERS: usize = 1024;
pub const NUM_TICKS: usize = 256;
pub const ID_TABLE_CAP: usize = 2048;
const ID_TABLE_MASK: usize = ID_TABLE_CAP - 1;

const NONE_HANDLE: u16 = 0;
const ID_EMPTY: u32 = 0;
const ID_TOMBSTONE: u32 = u32::MAX;

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderNode {
    pub order_id: u32,
    pub trader_id: u32,
    pub qty: u64,
    pub tick_idx: u16,
    pub prev: u16,
    pub next: u16,
    pub side: u8,
    pub active: u8,
    _pad: [u8; 8],
}

impl OrderNode {
    const ZERO: Self = Self {
        order_id: 0,
        trader_id: 0,
        qty: 0,
        tick_idx: 0,
        prev: NONE_HANDLE,
        next: NONE_HANDLE,
        side: 0,
        active: 0,
        _pad: [0; 8],
    };
}

#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriceLevel {
    pub head: u16,
    pub tail: u16,
    pub count: u16,
    _pad: u16,
}

impl PriceLevel {
    const EMPTY: Self = Self {
        head: NONE_HANDLE,
        tail: NONE_HANDLE,
        count: 0,
        _pad: 0,
    };
}

#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdSlot {
    pub key: u32,
    pub handle: u16,
    _pad: u16,
}

impl IdSlot {
    const EMPTY: Self = Self {
        key: ID_EMPTY,
        handle: NONE_HANDLE,
        _pad: 0,
    };
}

const _: () = assert!(core::mem::size_of::<OrderNode>() == 32);
const _: () = assert!(core::mem::size_of::<PriceLevel>() == 8);
const _: () = assert!(core::mem::size_of::<IdSlot>() == 8);
const _: () = assert!(MAX_ORDERS.is_power_of_two());
const _: () = assert!(NUM_TICKS == 256);
const _: () = assert!(ID_TABLE_CAP.is_power_of_two());

/// Flat bounded slab CLOB state.
pub struct SlabBook {
    nodes: [OrderNode; MAX_ORDERS],
    bids: [PriceLevel; NUM_TICKS],
    asks: [PriceLevel; NUM_TICKS],
    id_table: [IdSlot; ID_TABLE_CAP],
    free_stack: [u16; MAX_ORDERS],
    bid_bitmap: [u64; 4],
    ask_bitmap: [u64; 4],
    base_tick: u32,
    next_bump: u16,
    free_top: u16,
    active_orders: u16,
}

impl SlabBook {
    #[allow(clippy::large_stack_arrays)]
    #[cfg_attr(feature = "opt-size-cold", optimize(size))]
    pub fn new(base_tick: u32) -> Self {
        Self {
            nodes: [OrderNode::ZERO; MAX_ORDERS],
            bids: [PriceLevel::EMPTY; NUM_TICKS],
            asks: [PriceLevel::EMPTY; NUM_TICKS],
            id_table: [IdSlot::EMPTY; ID_TABLE_CAP],
            free_stack: [NONE_HANDLE; MAX_ORDERS],
            bid_bitmap: [0; 4],
            ask_bitmap: [0; 4],
            base_tick,
            next_bump: 0,
            free_top: 0,
            active_orders: 0,
        }
    }

    /// Rebuilds the book that `snapshot` describes, after checking that `snapshot` is canonical,
    /// that it hashes to `header.prev_state_root`, and that the batch of `header` continues it.
    pub fn from_snapshot<H: BatchHasher>(
        header: &BatchHeader,
        snapshot: &[u8],
    ) -> Result<Self, DecodeError> {
        let mut book = Self::new(header.base_tick);
        load_snapshot::<H, Self>(&mut book, header, snapshot)?;
        Ok(book)
    }

    #[inline]
    pub fn active_orders(&self) -> u16 {
        self.active_orders
    }

    /// Zero-multiplication hash mixer for power-of-two open addressing.
    #[inline]
    fn id_bucket(order_id: u32) -> usize {
        let mixed = order_id ^ (order_id >> 11) ^ (order_id >> 5);
        (mixed as usize) & ID_TABLE_MASK
    }

    #[inline]
    #[cfg_attr(feature = "opt-size-cold", optimize(speed))]
    fn id_find(&self, order_id: u32) -> Option<u16> {
        let mut idx = Self::id_bucket(order_id);
        let mut probes = 0usize;
        while probes < ID_TABLE_CAP {
            let entry = self.id_table[idx];
            if entry.key == order_id {
                return Some(entry.handle);
            }
            if entry.key == ID_EMPTY {
                return None;
            }
            idx = (idx + 1) & ID_TABLE_MASK;
            probes += 1;
        }
        None
    }

    #[inline]
    fn id_insert(&mut self, order_id: u32, handle: u16) {
        let mut idx = Self::id_bucket(order_id);
        let mut first_tombstone: Option<usize> = None;
        let mut probes = 0usize;
        while probes < ID_TABLE_CAP {
            let entry = self.id_table[idx];
            if entry.key == ID_EMPTY {
                let target = first_tombstone.unwrap_or(idx);
                self.id_table[target] = IdSlot {
                    key: order_id,
                    handle,
                    _pad: 0,
                };
                return;
            }
            if entry.key == ID_TOMBSTONE && first_tombstone.is_none() {
                first_tombstone = Some(idx);
            }
            idx = (idx + 1) & ID_TABLE_MASK;
            probes += 1;
        }
        if let Some(target) = first_tombstone {
            self.id_table[target] = IdSlot {
                key: order_id,
                handle,
                _pad: 0,
            };
        }
    }

    #[inline]
    fn id_remove(&mut self, order_id: u32) {
        let mut idx = Self::id_bucket(order_id);
        let mut probes = 0usize;
        while probes < ID_TABLE_CAP {
            let entry = self.id_table[idx];
            if entry.key == order_id {
                self.id_table[idx] = IdSlot {
                    key: ID_TOMBSTONE,
                    handle: NONE_HANDLE,
                    _pad: 0,
                };
                return;
            }
            if entry.key == ID_EMPTY {
                return;
            }
            idx = (idx + 1) & ID_TABLE_MASK;
            probes += 1;
        }
    }

    #[inline]
    fn alloc_handle(&mut self) -> Option<u16> {
        if self.free_top > 0 {
            self.free_top -= 1;
            let h = self.free_stack[usize::from(self.free_top)];
            return Some(h);
        }
        if usize::from(self.next_bump) < MAX_ORDERS {
            self.next_bump += 1;
            return Some(self.next_bump);
        }
        None
    }

    #[inline]
    fn free_handle(&mut self, handle: u16) {
        let idx = usize::from(handle - 1);
        self.nodes[idx].active = 0;
        self.nodes[idx].prev = NONE_HANDLE;
        self.nodes[idx].next = NONE_HANDLE;
        self.free_stack[usize::from(self.free_top)] = handle;
        self.free_top += 1;
    }

    #[inline]
    fn set_bit(bitmap: &mut [u64; 4], tick_idx: u16) {
        let w = usize::from(tick_idx >> 6);
        let b = u32::from(tick_idx & 63);
        bitmap[w] |= 1u64 << b;
    }

    #[inline]
    fn clear_bit(bitmap: &mut [u64; 4], tick_idx: u16) {
        let w = usize::from(tick_idx >> 6);
        let b = u32::from(tick_idx & 63);
        bitmap[w] &= !(1u64 << b);
    }

    /// Zero-MUL MSB bit index (`0..=63`) for non-zero `x`.
    ///
    /// Without `Zbb`, LLVM lowers `leading_zeros`/`ilog2` to a bit smear plus SWAR popcount that
    /// ends in a `MUL` by `0x0101_0101_0101_0101`, and `trailing_zeros` to a De Bruijn `MUL` plus
    /// table lookup. Shift-only scans avoid both.
    #[inline]
    #[cfg_attr(feature = "opt-size-cold", optimize(speed))]
    fn msb64(mut x: u64) -> u32 {
        let mut r = 0u32;
        if (x >> 32) != 0 {
            x >>= 32;
            r += 32;
        }
        if (x >> 16) != 0 {
            x >>= 16;
            r += 16;
        }
        if (x >> 8) != 0 {
            x >>= 8;
            r += 8;
        }
        if (x >> 4) != 0 {
            x >>= 4;
            r += 4;
        }
        if (x >> 2) != 0 {
            x >>= 2;
            r += 2;
        }
        if (x >> 1) != 0 {
            r += 1;
        }
        r
    }

    /// Zero-MUL LSB bit index (`0..=63`) for non-zero `x`.
    #[inline]
    #[cfg_attr(feature = "opt-size-cold", optimize(speed))]
    fn lsb64(x: u64) -> u32 {
        Self::msb64(x.isolate_lowest_one())
    }

    /// Highest active bid tick index (`0..256`), or `None` if bid side empty.
    #[inline]
    pub fn best_bid_idx(&self) -> Option<u16> {
        let mut w = 4usize;
        while w > 0 {
            w -= 1;
            let bits = self.bid_bitmap[w];
            if bits != 0 {
                let hi = Self::msb64(bits);
                return Some(((w as u16) << 6) | (hi as u16));
            }
        }
        None
    }

    /// Lowest active ask tick index (`0..256`), or `None` if ask side empty.
    #[inline]
    pub fn best_ask_idx(&self) -> Option<u16> {
        let mut w = 0usize;
        while w < 4 {
            let bits = self.ask_bitmap[w];
            if bits != 0 {
                let lo = Self::lsb64(bits);
                return Some(((w as u16) << 6) | (lo as u16));
            }
            w += 1;
        }
        None
    }

    fn push_resting(
        &mut self,
        order_id: u32,
        trader_id: u32,
        side: Side,
        tick_idx: u16,
        qty: u64,
    ) -> bool {
        let Some(handle) = self.alloc_handle() else {
            return false;
        };
        let slot = usize::from(handle - 1);
        let t = usize::from(tick_idx);
        let prev_tail = match side {
            Side::Bid => self.bids[t].tail,
            Side::Ask => self.asks[t].tail,
        };
        self.nodes[slot] = OrderNode {
            order_id,
            trader_id,
            qty,
            tick_idx,
            prev: prev_tail,
            next: NONE_HANDLE,
            side: side as u8,
            active: 1,
            _pad: [0; 8],
        };
        if prev_tail != NONE_HANDLE {
            self.nodes[usize::from(prev_tail - 1)].next = handle;
        }
        match side {
            Side::Bid => {
                let lvl = &mut self.bids[t];
                if lvl.head == NONE_HANDLE {
                    lvl.head = handle;
                    Self::set_bit(&mut self.bid_bitmap, tick_idx);
                }
                lvl.tail = handle;
                lvl.count += 1;
            }
            Side::Ask => {
                let lvl = &mut self.asks[t];
                if lvl.head == NONE_HANDLE {
                    lvl.head = handle;
                    Self::set_bit(&mut self.ask_bitmap, tick_idx);
                }
                lvl.tail = handle;
                lvl.count += 1;
            }
        }
        self.id_insert(order_id, handle);
        self.active_orders += 1;
        true
    }

    fn remove_handle(&mut self, handle: u16) {
        let slot = usize::from(handle - 1);
        let node = self.nodes[slot];
        let prev = node.prev;
        let next = node.next;
        let t = usize::from(node.tick_idx);

        if prev != NONE_HANDLE {
            self.nodes[usize::from(prev - 1)].next = next;
        }
        if next != NONE_HANDLE {
            self.nodes[usize::from(next - 1)].prev = prev;
        }

        if node.side == (Side::Bid as u8) {
            let lvl = &mut self.bids[t];
            if lvl.head == handle {
                lvl.head = next;
            }
            if lvl.tail == handle {
                lvl.tail = prev;
            }
            lvl.count -= 1;
            if lvl.count == 0 {
                Self::clear_bit(&mut self.bid_bitmap, node.tick_idx);
            }
        } else {
            let lvl = &mut self.asks[t];
            if lvl.head == handle {
                lvl.head = next;
            }
            if lvl.tail == handle {
                lvl.tail = prev;
            }
            lvl.count -= 1;
            if lvl.count == 0 {
                Self::clear_bit(&mut self.ask_bitmap, node.tick_idx);
            }
        }

        self.id_remove(node.order_id);
        self.free_handle(handle);
        self.active_orders -= 1;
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

    /// Like [`Self::execute_batch`], but also writes the canonical snapshot of the resulting book
    /// to the front of `snapshot` and returns its length.
    ///
    /// The snapshot is the exact byte stream hashed into `state_root`, so
    /// `H::digest(&snapshot[..len]) == output.state_root`.
    pub fn execute_batch_and_snapshot<H: BatchHasher>(
        &mut self,
        header: &BatchHeader,
        raw_input: &[u8],
        trusted_seed: Option<&[u8; 64]>,
        snapshot: &mut [u8; MAX_SNAPSHOT_BYTES],
    ) -> Result<(BatchOutput, usize), DecodeError> {
        let mut len = 0usize;
        let output = self.execute_batch_tapped::<H>(header, raw_input, trusted_seed, |bytes| {
            snapshot[len..len + bytes.len()].copy_from_slice(bytes);
            len += bytes.len();
        })?;
        Ok((output, len))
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
        let mut i = 0usize;
        while i < count {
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
                let best_bid = match self.best_bid_idx() {
                    Some(idx) => self.base_tick + u32::from(idx),
                    None => u32::MAX,
                };
                let best_ask = match self.best_ask_idx() {
                    Some(idx) => self.base_tick + u32::from(idx),
                    None => u32::MAX,
                };
                rolling_root = commit_per_order::<H>(
                    rolling_root,
                    cmd.seq,
                    cmd.order_id,
                    best_bid,
                    best_ask,
                    u32::from(self.active_orders),
                    fill_count,
                    reject_count,
                    total_fee,
                    reject_code,
                );
            }

            i += 1;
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
        if cmd.order_id == ID_EMPTY || cmd.order_id == ID_TOMBSTONE {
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
        let Some(handle) = self.id_find(cmd.order_id) else {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::OrderNotFound as u8;
        };
        let node = self.nodes[usize::from(handle - 1)];
        if node.trader_id != cmd.trader_id {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::UnauthorizedCancel as u8;
        }
        self.remove_handle(handle);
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
        if self.id_find(cmd.order_id).is_some() {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::DuplicateOrderId as u8;
        }

        let tick_idx = rel_tick as u16;
        let mut remaining = cmd.qty_lots;
        let mut cancelled_by_stp = false;
        let mut last_reject = 0u8;

        while remaining > 0 {
            let best_opp = match side {
                Side::Bid => match self.best_ask_idx() {
                    Some(ask) if ask <= tick_idx => ask,
                    _ => break,
                },
                Side::Ask => match self.best_bid_idx() {
                    Some(bid) if bid >= tick_idx => bid,
                    _ => break,
                },
            };

            let maker_handle = match side {
                Side::Bid => self.asks[usize::from(best_opp)].head,
                Side::Ask => self.bids[usize::from(best_opp)].head,
            };
            if maker_handle == NONE_HANDLE {
                break;
            }

            let maker_slot = usize::from(maker_handle - 1);
            let maker = self.nodes[maker_slot];

            // Explicit Self-Trade Prevention (STP).
            if maker.trader_id == cmd.trader_id {
                *reject_count = reject_count.saturating_add(1);
                last_reject = RejectReason::SelfTradePrevented as u8;
                if cmd.stp_raw == 0 {
                    cancelled_by_stp = true;
                    break;
                }
                self.remove_handle(maker_handle);
                continue;
            }

            let fill_qty = if remaining < maker.qty {
                remaining
            } else {
                maker.qty
            };
            let exec_price = self.base_tick + u32::from(best_opp);
            let fee = compute_fill_fee(fill_qty, exec_price, header.fee_bps);
            *fill_count = fill_count.saturating_add(1);
            *total_fee = total_fee.saturating_add(fee);

            let rec = FillRecord {
                seq: cmd.seq,
                maker_order_id: maker.order_id,
                taker_order_id: cmd.order_id,
                maker_trader_id: maker.trader_id,
                taker_trader_id: cmd.trader_id,
                exec_price,
                fill_qty,
                fee,
            };
            fill_hasher.update(&rec.to_le_bytes());

            remaining -= fill_qty;
            let new_maker_qty = maker.qty - fill_qty;
            if new_maker_qty == 0 {
                self.remove_handle(maker_handle);
            } else {
                self.nodes[maker_slot].qty = new_maker_qty;
            }
        }

        if remaining > 0
            && !cancelled_by_stp
            && !self.push_resting(cmd.order_id, cmd.trader_id, side, tick_idx, remaining)
        {
            *reject_count = reject_count.saturating_add(1);
            return RejectReason::BookFull as u8;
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
        hdr[52..56].copy_from_slice(&u32::from(self.active_orders).to_le_bytes());
        hdr[56..64].copy_from_slice(&ending_seq.to_le_bytes());
        hdr[64..72].copy_from_slice(&fill_count.to_le_bytes());
        hdr[72..80].copy_from_slice(&reject_count.to_le_bytes());
        hdr[80..88].copy_from_slice(&total_fee.to_le_bytes());
        hdr[88] = commit_mode as u8;
        h.update(&hdr);
        tap(&hdr);

        // Canonical bids walk: highest tick down to lowest, FIFO within tick.
        let mut w = 4usize;
        while w > 0 {
            w -= 1;
            let mut bits = self.bid_bitmap[w];
            while bits != 0 {
                let hi = Self::msb64(bits);
                bits &= !(1u64 << hi);
                let tick_idx = ((w as u16) << 6) | (hi as u16);
                let mut cur = self.bids[usize::from(tick_idx)].head;
                while cur != NONE_HANDLE {
                    let node = self.nodes[usize::from(cur - 1)];
                    let rec = encode_resting_order(
                        Side::Bid as u8,
                        self.base_tick + u32::from(tick_idx),
                        node.order_id,
                        node.trader_id,
                        node.qty,
                    );
                    h.update(&rec);
                    tap(&rec);
                    cur = node.next;
                }
            }
        }

        // Canonical asks walk: lowest tick up to highest, FIFO within tick.
        let mut w = 0usize;
        while w < 4 {
            let mut bits = self.ask_bitmap[w];
            while bits != 0 {
                let lo = Self::lsb64(bits);
                bits &= bits - 1;
                let tick_idx = ((w as u16) << 6) | (lo as u16);
                let mut cur = self.asks[usize::from(tick_idx)].head;
                while cur != NONE_HANDLE {
                    let node = self.nodes[usize::from(cur - 1)];
                    let rec = encode_resting_order(
                        Side::Ask as u8,
                        self.base_tick + u32::from(tick_idx),
                        node.order_id,
                        node.trader_id,
                        node.qty,
                    );
                    h.update(&rec);
                    tap(&rec);
                    cur = node.next;
                }
            }
            w += 1;
        }

        h.finalize()
    }
}

impl WarmBook for SlabBook {
    #[inline]
    fn contains_order(&self, order_id: u32) -> bool {
        self.id_find(order_id).is_some()
    }

    #[inline]
    fn rest_order(&mut self, order: &SnapshotOrder, tick_idx: u16) -> bool {
        self.push_resting(
            order.order_id,
            order.trader_id,
            order.side,
            tick_idx,
            order.qty,
        )
    }

    #[inline]
    fn is_crossed(&self) -> bool {
        matches!((self.best_bid_idx(), self.best_ask_idx()), (Some(bid), Some(ask)) if bid >= ask)
    }
}

#[inline]
#[cfg_attr(feature = "opt-size-cold", optimize(size))]
pub(crate) fn derive_effective_root<H: BatchHasher>(
    prev_state_root: [u8; 32],
    trusted_seed: Option<&[u8; 64]>,
) -> [u8; 32] {
    match trusted_seed {
        None => prev_state_root,
        Some(seed) => {
            let mut buf = [0u8; 112];
            buf[0..16].copy_from_slice(b"CLOB_TSEED_V1\0\0\0");
            buf[16..48].copy_from_slice(&prev_state_root);
            buf[48..112].copy_from_slice(seed);
            H::digest(&buf)
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
#[cfg_attr(feature = "opt-size-cold", optimize(size))]
pub(crate) fn commit_per_order<H: BatchHasher>(
    rolling_root: [u8; 32],
    seq: u64,
    order_id: u32,
    best_bid: u32,
    best_ask: u32,
    active_orders: u32,
    fill_count: u64,
    reject_count: u64,
    total_fee: u64,
    reject_code: u8,
) -> [u8; 32] {
    let mut buf = [0u8; 104];
    buf[0..16].copy_from_slice(b"CLOB_ORDER_V1\0\0\0");
    buf[16..48].copy_from_slice(&rolling_root);
    buf[48..56].copy_from_slice(&seq.to_le_bytes());
    buf[56..60].copy_from_slice(&order_id.to_le_bytes());
    buf[60..64].copy_from_slice(&best_bid.to_le_bytes());
    buf[64..68].copy_from_slice(&best_ask.to_le_bytes());
    buf[68..72].copy_from_slice(&active_orders.to_le_bytes());
    buf[72..80].copy_from_slice(&fill_count.to_le_bytes());
    buf[80..88].copy_from_slice(&reject_count.to_le_bytes());
    buf[88..96].copy_from_slice(&total_fee.to_le_bytes());
    buf[96] = reject_code;
    H::digest(&buf)
}

#[inline]
#[cfg_attr(feature = "opt-size-cold", optimize(size))]
pub(crate) fn encode_resting_order(
    side: u8,
    price_tick: u32,
    order_id: u32,
    trader_id: u32,
    qty: u64,
) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[0] = side;
    buf[4..8].copy_from_slice(&price_tick.to_le_bytes());
    buf[8..12].copy_from_slice(&order_id.to_le_bytes());
    buf[12..16].copy_from_slice(&trader_id.to_le_bytes());
    buf[16..24].copy_from_slice(&qty.to_le_bytes());
    buf
}
