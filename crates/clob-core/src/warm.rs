//! Authenticated warm-book execution (`batch_k -> batch_{k+1}`).
//!
//! `batch_k` commits to its resulting book with `state_root = H(snapshot)`, where `snapshot` is the
//! canonical `CLOB_STATE_V1` byte stream (header plus every resting order in price-time order). The
//! next batch names that digest in its `prev_state_root` and ships the snapshot itself as a
//! preimage. Loading recomputes the digest, so a proof of `batch_{k+1}` states: "starting from the
//! book committed to by `prev_state_root`, this batch yields this output". A verifier links two
//! proofs by comparing `batch_k`'s public `state_root` with `batch_{k+1}`'s public
//! `prev_state_root`; no proof looks inside another one.

use crate::hash::BatchHasher;
use crate::slab::NUM_TICKS;
use crate::wire::{
    snapshot_order_offset, BatchHeader, BatchOutput, Side, SnapshotHeader, SnapshotOrder,
    WarmInput, SNAPSHOT_HEADER_BYTES, SNAPSHOT_ORDER_BYTES,
};
use crate::{DecodeError, SlabBook};

/// What a book needs to be rebuilt from a snapshot.
pub(crate) trait WarmBook {
    fn contains_order(&self, order_id: u32) -> bool;
    /// Appends `order` behind the orders already resting at its price. `false` if the book is full.
    fn rest_order(&mut self, order: &SnapshotOrder, tick_idx: u16) -> bool;
    /// Whether the best bid is at or above the best ask.
    fn is_crossed(&self) -> bool;
}

/// Hashes `snapshot` and loads it into `book`, which must be new, in a single pass.
///
/// Every rule that a book reachable by matching satisfies is checked separately from the digest:
/// field bounds, unique order IDs, canonical order and an uncrossed spread. After an `Err` the book
/// may be partly loaded and must be discarded.
#[cfg_attr(feature = "opt-size-cold", optimize(size))]
pub(crate) fn load_snapshot<H: BatchHasher, B: WarmBook>(
    book: &mut B,
    header: &BatchHeader,
    snapshot: &[u8],
) -> Result<(), DecodeError> {
    let head = SnapshotHeader::decode(snapshot)?;
    if head.base_tick != header.base_tick {
        return Err(DecodeError::SnapshotBaseTickMismatch);
    }
    if head.ending_seq != header.start_seq {
        return Err(DecodeError::SnapshotSeqMismatch);
    }

    let mut hasher = H::new();
    hasher.update(&snapshot[..SNAPSHOT_HEADER_BYTES]);

    // Canonical order: bids from the highest tick down, then asks from the lowest tick up.
    let mut prev_bid_tick = u32::MAX;
    let mut prev_ask_tick = 0u32;
    let mut in_asks = false;

    let count = head.active_orders as usize;
    let mut i = 0usize;
    while i < count {
        let off = snapshot_order_offset(i);
        let rec = &snapshot[off..off + SNAPSHOT_ORDER_BYTES];
        hasher.update(rec);
        let order = SnapshotOrder::decode(rec)?;

        let rel_tick = order.price_tick.wrapping_sub(head.base_tick);
        if rel_tick >= NUM_TICKS as u32 {
            return Err(DecodeError::InvalidSnapshot);
        }
        let canonical = match order.side {
            Side::Bid => !in_asks && order.price_tick <= prev_bid_tick,
            Side::Ask => order.price_tick >= prev_ask_tick,
        };
        if !canonical {
            return Err(DecodeError::SnapshotCanonicalOrder);
        }
        match order.side {
            Side::Bid => prev_bid_tick = order.price_tick,
            Side::Ask => {
                in_asks = true;
                prev_ask_tick = order.price_tick;
            }
        }

        if book.contains_order(order.order_id) || !book.rest_order(&order, rel_tick as u16) {
            return Err(DecodeError::InvalidSnapshot);
        }
        i += 1;
    }

    if book.is_crossed() {
        return Err(DecodeError::SnapshotCrossedBook);
    }
    if hasher.finalize() != header.prev_state_root {
        return Err(DecodeError::PreStateRootMismatch);
    }
    Ok(())
}

/// Execute the batch of a `CLBW` warm input on the flat slab rebuilt from its snapshot.
///
/// Fails unless the snapshot is canonical, hashes to the batch's `prev_state_root` and ends at the
/// batch's `start_seq`, all before the batch runs.
pub fn execute_warm_batch_slab<H: BatchHasher>(input: &[u8]) -> Result<BatchOutput, DecodeError> {
    let warm = WarmInput::decode(input)?;
    let header = BatchHeader::decode(warm.batch)?;
    // Loaded in place: returning a 54 KiB book by value could copy it on the guest stack.
    let mut book = SlabBook::new(header.base_tick);
    load_snapshot::<H, SlabBook>(&mut book, &header, warm.snapshot)?;
    book.execute_batch::<H>(&header, warm.batch, None)
}

/// Execute the batch of a `CLBW` warm input on the `BTreeMap` book rebuilt from its snapshot, with
/// the same checks as [`execute_warm_batch_slab`].
#[cfg(feature = "alloc")]
pub fn execute_warm_batch_btreemap<H: BatchHasher>(
    input: &[u8],
) -> Result<BatchOutput, DecodeError> {
    let warm = WarmInput::decode(input)?;
    let header = BatchHeader::decode(warm.batch)?;
    let mut book = crate::BTreeBook::new(header.base_tick);
    load_snapshot::<H, crate::BTreeBook>(&mut book, &header, warm.snapshot)?;
    book.execute_batch::<H>(&header, warm.batch, None)
}
