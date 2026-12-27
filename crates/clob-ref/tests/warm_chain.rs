//! Differential and negative tests of authenticated warm-book execution (`batch_k -> batch_{k+1}`).
//!
//! Every accepted or rejected input goes through the flat slab, the `BTreeMap` book and the
//! independent reference, which must agree on the output or on the exact error.

use clob_core::wire::{BatchHeader, OrderCmd, Side, StpMode, FLAG_PER_ORDER_COMMIT, WIRE_VERSION};
use clob_core::{
    execute_warm_batch_btreemap, execute_warm_batch_slab, BTreeBook, BatchHasher, BatchOutput,
    DecodeError, PureKeccak256, SlabBook, WarmInput, FEE_MUL_ENABLED, HEADER_BYTES, MAX_BASE_TICK,
    MAX_ORDERS, MAX_ORDER_QTY, MAX_SNAPSHOT_BYTES, NUM_TICKS, ORDER_BYTES, PER_ORDER_COMMIT_FORCED,
    SNAPSHOT_HEADER_BYTES, SNAPSHOT_ORDER_BYTES, WARM_HEADER_BYTES,
};
use clob_ref::generator::{encode_batch, encode_warm_input, generate_orders_from_seq, Workload};
use clob_ref::{execute_warm_reference, run_reference, run_warm_reference, Sha3KeccakOracle};

#[allow(dead_code)]
#[path = "../../../prover/shared/framing.rs"]
mod framing;

const BASE: u32 = 10_000;
const GENESIS_ROOT: [u8; 32] = [0x11; 32];

fn header(orders: &[OrderCmd], flags: u16, start_seq: u64, prev: [u8; 32]) -> BatchHeader {
    BatchHeader {
        version: WIRE_VERSION,
        flags,
        base_tick: BASE,
        order_count: u32::try_from(orders.len()).unwrap(),
        start_seq,
        fee_bps: 30,
        prev_state_root: prev,
    }
}

/// Result of one batch, after all three engines agreed on it.
struct Step {
    output: BatchOutput,
    snapshot: Vec<u8>,
    carried_fills: u64,
    carried_cancels: u64,
}

impl Step {
    /// Canonical resting-order records, without the header.
    fn resting(&self) -> &[u8] {
        &self.snapshot[SNAPSHOT_HEADER_BYTES..]
    }
}

fn snapshot_buffer() -> Box<[u8; MAX_SNAPSHOT_BYTES]> {
    vec![0u8; MAX_SNAPSHOT_BYTES]
        .into_boxed_slice()
        .try_into()
        .unwrap()
}

fn run_cold(batch: &[u8]) -> Step {
    let header = BatchHeader::decode(batch).unwrap();
    let mut buf = snapshot_buffer();
    let (slab, len) = SlabBook::new(header.base_tick)
        .execute_batch_and_snapshot::<PureKeccak256>(&header, batch, None, &mut buf)
        .unwrap();
    let btree = BTreeBook::new(header.base_tick)
        .execute_batch_and_snapshot::<PureKeccak256>(&header, batch, None)
        .unwrap();
    let reference =
        run_reference::<Sha3KeccakOracle>(batch, None, FEE_MUL_ENABLED, PER_ORDER_COMMIT_FORCED)
            .unwrap();
    assert_eq!(
        (slab, &buf[..len]),
        (reference.output, &reference.snapshot[..])
    );
    assert_eq!(btree, (reference.output, reference.snapshot.clone()));
    finish(reference)
}

fn run_warm(warm: &[u8]) -> Step {
    let parts = WarmInput::decode(warm).unwrap();
    let header = BatchHeader::decode(parts.batch).unwrap();
    let mut buf = snapshot_buffer();
    let (slab, len) = SlabBook::from_snapshot::<PureKeccak256>(&header, parts.snapshot)
        .unwrap()
        .execute_batch_and_snapshot::<PureKeccak256>(&header, parts.batch, None, &mut buf)
        .unwrap();
    let btree = BTreeBook::from_snapshot::<PureKeccak256>(&header, parts.snapshot)
        .unwrap()
        .execute_batch_and_snapshot::<PureKeccak256>(&header, parts.batch, None)
        .unwrap();
    let reference =
        run_warm_reference::<Sha3KeccakOracle>(warm, FEE_MUL_ENABLED, PER_ORDER_COMMIT_FORCED)
            .unwrap();
    assert_eq!(
        (slab, &buf[..len]),
        (reference.output, &reference.snapshot[..])
    );
    assert_eq!(btree, (reference.output, reference.snapshot.clone()));
    assert_eq!(all_engines(warm), Ok(reference.output));
    finish(reference)
}

fn finish(run: clob_ref::ReferenceRun) -> Step {
    assert_eq!(PureKeccak256::digest(&run.snapshot), run.output.state_root);
    Step {
        output: run.output,
        snapshot: run.snapshot,
        carried_fills: run.carried_fills,
        carried_cancels: run.carried_cancels,
    }
}

/// Runs the public warm entry points and requires the same output or the same error from each.
fn all_engines(warm: &[u8]) -> Result<BatchOutput, DecodeError> {
    let slab = execute_warm_batch_slab::<PureKeccak256>(warm);
    assert_eq!(slab, execute_warm_batch_btreemap::<PureKeccak256>(warm));
    assert_eq!(
        slab,
        execute_warm_reference(warm, FEE_MUL_ENABLED, PER_ORDER_COMMIT_FORCED)
    );
    slab
}

/// Executes `batches` as a chain in which each batch authenticates the previous snapshot.
fn run_chain(batches: &[&[OrderCmd]], flags: u16) -> Vec<Step> {
    let mut steps: Vec<Step> = Vec::new();
    let mut seq = 0u64;
    for orders in batches {
        let step = match steps.last() {
            None => run_cold(&encode_batch(
                &header(orders, flags, seq, GENESIS_ROOT),
                orders,
            )),
            Some(prev) => {
                let batch =
                    encode_batch(&header(orders, flags, seq, prev.output.state_root), orders);
                run_warm(&encode_warm_input(&prev.snapshot, &batch))
            }
        };
        seq += orders.len() as u64;
        assert_eq!(step.output.ending_seq, seq);
        steps.push(step);
    }
    steps
}

/// The final book and the summed counters of a chain must match one batch with all orders.
fn assert_matches_single_batch(steps: &[Step], orders: &[OrderCmd], flags: u16) {
    let single = run_cold(&encode_batch(
        &header(orders, flags, 0, GENESIS_ROOT),
        orders,
    ));
    let last = steps.last().unwrap();
    assert_eq!(last.resting(), single.resting());
    assert_eq!(last.output.ending_seq, single.output.ending_seq);
    let sum = |field: fn(&BatchOutput) -> u64| steps.iter().map(|s| field(&s.output)).sum::<u64>();
    assert_eq!(sum(|o| o.fill_count), single.output.fill_count);
    assert_eq!(sum(|o| o.reject_count), single.output.reject_count);
    assert_eq!(sum(|o| o.total_fee), single.output.total_fee);
}

#[test]
fn three_batch_chains_match_across_engines_and_equal_one_batch() {
    let mut carried_fills = 0;
    let mut carried_cancels = 0;
    for workload in [Workload::Resting, Workload::Balanced, Workload::Sweeping] {
        for flags in [0, FLAG_PER_ORDER_COMMIT] {
            for (a, b, c) in [(256, 256, 64), (64, 200, 1), (1, 7, 90), (0, 33, 0)] {
                let orders = generate_orders_from_seq(workload, a + b + c, 0xC10B_0003, BASE, 0);
                let steps = run_chain(&[&orders[..a], &orders[a..a + b], &orders[a + b..]], flags);
                assert_matches_single_batch(&steps, &orders, flags);
                carried_fills += steps.iter().map(|s| s.carried_fills).sum::<u64>();
                carried_cancels += steps.iter().map(|s| s.carried_cancels).sum::<u64>();
            }
        }
    }
    // The generated flow has to reach into earlier batches, or the chain would prove nothing new.
    assert!(carried_fills > 0 && carried_cancels > 0);
}

#[test]
fn later_batches_fill_cancel_and_self_trade_against_earlier_orders() {
    use StpMode::{CancelIncoming, CancelResting};
    let batch_0 = [
        OrderCmd::limit(1, 1, 1, Side::Bid, BASE + 90, 50, CancelIncoming),
        OrderCmd::limit(2, 2, 2, Side::Bid, BASE + 90, 30, CancelIncoming),
        OrderCmd::limit(3, 3, 3, Side::Bid, BASE + 80, 20, CancelIncoming),
        OrderCmd::limit(4, 4, 4, Side::Ask, BASE + 100, 40, CancelIncoming),
        OrderCmd::limit(5, 5, 5, Side::Ask, BASE + 110, 60, CancelIncoming),
    ];
    let batch_1 = [
        // Fills order 1 (50) before order 2 (10 of 30): FIFO survives the snapshot.
        OrderCmd::limit(6, 6, 9, Side::Ask, BASE + 90, 60, CancelIncoming),
        // Trader 4 meets its own ask from batch 0: the taker is dropped, the maker stays.
        OrderCmd::limit(7, 7, 4, Side::Bid, BASE + 100, 5, CancelIncoming),
        // Trader 5 removes its own ask from batch 0 after filling order 4, then rests 35.
        OrderCmd::limit(8, 8, 5, Side::Bid, BASE + 110, 75, CancelResting),
        // Order ID 3 is still resting from batch 0.
        OrderCmd::limit(9, 3, 7, Side::Bid, BASE + 70, 1, CancelIncoming),
    ];
    let batch_2 = [
        // Only the owner may cancel an order from batch 0, and only once.
        OrderCmd::cancel(10, 3, 8),
        OrderCmd::cancel(11, 3, 3),
        OrderCmd::cancel(12, 3, 3),
        // Order 2 has 20 left after batch 1.
        OrderCmd::cancel(13, 2, 2),
        // Order 1 was filled in batch 1, so its ID is free again.
        OrderCmd::limit(14, 1, 6, Side::Ask, BASE + 120, 7, CancelIncoming),
    ];
    let steps = run_chain(&[&batch_0, &batch_1, &batch_2], 0);

    let counts: Vec<_> = steps
        .iter()
        .map(|s| {
            let o = &s.output;
            let resting = s.resting().len() / SNAPSHOT_ORDER_BYTES;
            (
                o.fill_count,
                o.reject_count,
                resting,
                s.carried_fills,
                s.carried_cancels,
            )
        })
        .collect();
    assert_eq!(
        counts,
        [(0, 0, 5, 0, 0), (3, 3, 3, 3, 0), (0, 2, 2, 0, 2)],
        "(fills, rejects, resting, carried fills, carried cancels)"
    );

    let record = |side: Side, tick: u32, id: u32, trader: u32, qty: u64| {
        let mut rec = [0u8; SNAPSHOT_ORDER_BYTES];
        rec[0] = side as u8;
        rec[4..8].copy_from_slice(&tick.to_le_bytes());
        rec[8..12].copy_from_slice(&id.to_le_bytes());
        rec[12..16].copy_from_slice(&trader.to_le_bytes());
        rec[16..24].copy_from_slice(&qty.to_le_bytes());
        rec
    };
    assert_eq!(
        steps[1].resting(),
        [
            record(Side::Bid, BASE + 110, 8, 5, 35),
            record(Side::Bid, BASE + 90, 2, 2, 20),
            record(Side::Bid, BASE + 80, 3, 3, 20),
        ]
        .concat()
    );
    assert_eq!(
        steps[2].resting(),
        [
            record(Side::Bid, BASE + 110, 8, 5, 35),
            record(Side::Ask, BASE + 120, 1, 6, 7),
        ]
        .concat()
    );
    let orders = [&batch_0[..], &batch_1, &batch_2].concat();
    assert_matches_single_batch(&steps, &orders, 0);
}

/// Why a verifier must insist on a warm guest after batch 0: stateless execution links to the same
/// root by value, but restarts from an empty book.
#[test]
fn stateless_execution_does_not_open_prev_state_root() {
    let orders = generate_orders_from_seq(Workload::Balanced, 300, 0xC10B_0004, BASE, 0);
    let steps = run_chain(&[&orders[..200], &orders[200..]], 0);
    let root_0 = steps[0].output.state_root;
    let batch_1 = encode_batch(&header(&orders[200..], 0, 200, root_0), &orders[200..]);

    let stateless = run_cold(&batch_1);
    assert_eq!(stateless.output.ending_seq, steps[1].output.ending_seq);
    assert_ne!(stateless.output.state_root, steps[1].output.state_root);
    assert_eq!((stateless.carried_fills, stateless.carried_cancels), (0, 0));
    assert!(steps[1].carried_fills > 0);
}

#[test]
fn a_full_book_and_a_full_batch_fit_the_guest_input_and_still_reject_order_1025() {
    let resting: Vec<OrderCmd> = (0..MAX_ORDERS as u32)
        .map(|i| {
            let (side, tick) = if i % 2 == 0 {
                (Side::Bid, BASE + i % 128)
            } else {
                (Side::Ask, BASE + 128 + i % 128)
            };
            OrderCmd::limit(
                u64::from(i) + 1,
                i + 1,
                1 + i % 16,
                side,
                tick,
                5,
                StpMode::CancelIncoming,
            )
        })
        .collect();
    // Every cancel targets a missing order except the last, which makes room for nothing.
    let mut next: Vec<OrderCmd> = (0..MAX_ORDERS as u32 - 1)
        .map(|i| OrderCmd::cancel(1_025 + u64::from(i), 5_000 + i, 1))
        .collect();
    next.push(OrderCmd::limit(
        2_048,
        9_999,
        3,
        Side::Bid,
        BASE,
        1,
        StpMode::CancelIncoming,
    ));

    let steps = run_chain(&[&resting, &next], 0);
    assert_eq!(steps[0].snapshot.len(), MAX_SNAPSHOT_BYTES);
    assert_eq!(steps[1].resting(), steps[0].resting());
    assert_eq!(steps[1].output.reject_count, 1_024);

    let input_len = WARM_HEADER_BYTES + MAX_SNAPSHOT_BYTES + HEADER_BYTES + 1_024 * ORDER_BYTES;
    assert_eq!(input_len, 57_520);
    assert!(input_len + 3 <= 65_536, "with a 3-byte Postcard prefix");
}

/// A small valid warm input: 3 bids (two at one price) and 3 asks, then 4 commands.
fn small_warm() -> (Vec<u8>, Vec<u8>) {
    let make = |id: u32, side: Side, offset: u32| {
        OrderCmd::limit(
            u64::from(id),
            id,
            id,
            side,
            BASE + offset,
            10 + u64::from(id),
            StpMode::CancelIncoming,
        )
    };
    let resting = [
        make(1, Side::Bid, 100),
        make(2, Side::Bid, 100),
        make(3, Side::Bid, 97),
        make(4, Side::Ask, 104),
        make(5, Side::Ask, 104),
        make(6, Side::Ask, 109),
    ];
    let first = run_cold(&encode_batch(
        &header(&resting, 0, 0, GENESIS_ROOT),
        &resting,
    ));
    let next = [
        OrderCmd::limit(7, 7, 20, Side::Ask, BASE + 100, 15, StpMode::CancelIncoming),
        OrderCmd::cancel(8, 5, 5),
        OrderCmd::limit(9, 9, 21, Side::Bid, BASE + 104, 4, StpMode::CancelResting),
        OrderCmd::cancel(10, 3, 3),
    ];
    let batch = encode_batch(&header(&next, 0, 6, first.output.state_root), &next);
    run_warm(&encode_warm_input(&first.snapshot, &batch));
    (first.snapshot, batch)
}

/// Points the batch at whatever `snapshot` now hashes to, as an attacker without a valid proof of
/// the previous batch would. Only the structural checks can reject the result.
fn rerooted(snapshot: &[u8], batch: &[u8]) -> Vec<u8> {
    let mut batch = batch.to_vec();
    batch[32..64].copy_from_slice(&PureKeccak256::digest(snapshot));
    encode_warm_input(snapshot, &batch)
}

#[test]
fn every_single_bit_flip_of_the_pre_state_is_rejected() {
    let (snapshot, batch) = small_warm();
    let warm = encode_warm_input(&snapshot, &batch);
    all_engines(&warm).unwrap();
    let batch_off = WARM_HEADER_BYTES + snapshot.len();
    let root = batch_off + 32..batch_off + 64;

    for bit in 0..warm.len() * 8 {
        let byte = bit / 8;
        let mut bad = warm.clone();
        bad[byte] ^= 1 << (bit % 8);
        let got = all_engines(&bad);
        if root.contains(&byte) {
            assert_eq!(
                got,
                Err(DecodeError::PreStateRootMismatch),
                "root bit {bit}"
            );
        } else if byte < batch_off {
            assert!(got.is_err(), "frame or snapshot bit {bit} was accepted");
        }
        // Other batch bits change the batch, not the pre-state: the engines only have to agree.
    }

    // The fields that no structural rule can judge must fall to the digest: the commitment anchor,
    // the counters of the previous batch, and in-range changes of an order.
    let order = |index: usize, field: usize| {
        WARM_HEADER_BYTES + SNAPSHOT_HEADER_BYTES + index * SNAPSHOT_ORDER_BYTES + field
    };
    for (name, byte) in [
        ("commit_anchor", WARM_HEADER_BYTES + 16),
        ("fill_count", WARM_HEADER_BYTES + 64),
        ("reject_count", WARM_HEADER_BYTES + 72),
        ("total_fee", WARM_HEADER_BYTES + 80),
        ("commit_mode", WARM_HEADER_BYTES + 88),
        ("price_tick", order(5, 4)),
        ("order_id", order(0, 9)),
        ("trader_id", order(0, 13)),
        ("qty", order(0, 16)),
    ] {
        let mut bad = warm.clone();
        bad[byte] ^= 1;
        assert_eq!(
            all_engines(&bad),
            Err(DecodeError::PreStateRootMismatch),
            "{name}"
        );
    }
}

#[test]
fn a_fifo_swap_inside_one_price_level_is_caught_by_the_digest() {
    let (snapshot, batch) = small_warm();
    let mut swapped = snapshot.clone();
    let (a, b) = (
        SNAPSHOT_HEADER_BYTES,
        SNAPSHOT_HEADER_BYTES + SNAPSHOT_ORDER_BYTES,
    );
    swapped.copy_within(b..b + SNAPSHOT_ORDER_BYTES, a);
    swapped[b..b + SNAPSHOT_ORDER_BYTES].copy_from_slice(&snapshot[a..b]);
    assert_eq!(
        all_engines(&encode_warm_input(&swapped, &batch)),
        Err(DecodeError::PreStateRootMismatch)
    );
    // It is a canonical snapshot of a different book, so only the root tells them apart.
    assert!(all_engines(&rerooted(&swapped, &batch)).is_ok());
}

#[test]
fn malformed_snapshots_are_rejected_even_when_the_root_matches() {
    use DecodeError::*;
    type Mutation = fn(&mut Vec<u8>);
    type Case = (&'static str, Mutation, DecodeError);

    fn order(index: usize, field: usize) -> usize {
        SNAPSHOT_HEADER_BYTES + index * SNAPSHOT_ORDER_BYTES + field
    }
    fn put32(s: &mut [u8], off: usize, value: u32) {
        s[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(s: &mut [u8], off: usize, value: u64) {
        s[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    // Orders: bids at +100, +100, +97, then asks at +104, +104, +109 (IDs 1..=6).
    let cases: &[Case] = &[
        ("magic", |s| s[0] ^= 1, InvalidSnapshot),
        ("commit_mode 2", |s| s[88] = 2, InvalidSnapshot),
        ("header reserved, first", |s| s[89] = 1, InvalidSnapshot),
        ("header reserved, last", |s| s[95] = 0x80, InvalidSnapshot),
        (
            "base_tick above maximum",
            |s| put32(s, 48, MAX_BASE_TICK + 1),
            BaseTickOverflow,
        ),
        (
            "base_tick of another window",
            |s| put32(s, 48, BASE - 1),
            SnapshotBaseTickMismatch,
        ),
        (
            "ending_seq behind",
            |s| put64(s, 56, 5),
            SnapshotSeqMismatch,
        ),
        ("ending_seq ahead", |s| put64(s, 56, 7), SnapshotSeqMismatch),
        (
            "1,025 orders",
            |s| {
                put32(s, 52, 1_025);
                s.resize(SNAPSHOT_HEADER_BYTES + 1_025 * SNAPSHOT_ORDER_BYTES, 0);
            },
            InvalidSnapshot,
        ),
        (
            "one order fewer than claimed",
            |s| s.truncate(order(5, 0)),
            LengthMismatch,
        ),
        (
            "one byte fewer than claimed",
            |s| s.truncate(order(6, 0) - 1),
            LengthMismatch,
        ),
        ("one byte more than claimed", |s| s.push(0), LengthMismatch),
        (
            "claims one order fewer",
            |s| put32(s, 52, 5),
            LengthMismatch,
        ),
        ("header cut short", |s| s.truncate(95), TooShort),
        ("empty", Vec::clear, TooShort),
        ("side 2", |s| s[order(5, 0)] = 2, InvalidSnapshot),
        (
            "order reserved, first",
            |s| s[order(0, 1)] = 1,
            InvalidSnapshot,
        ),
        (
            "order reserved, last",
            |s| s[order(5, 3)] = 1,
            InvalidSnapshot,
        ),
        ("order_id 0", |s| put32(s, order(0, 8), 0), InvalidSnapshot),
        (
            "order_id u32::MAX",
            |s| put32(s, order(0, 8), u32::MAX),
            InvalidSnapshot,
        ),
        (
            "trader_id 0",
            |s| put32(s, order(3, 12), 0),
            InvalidSnapshot,
        ),
        ("qty 0", |s| put64(s, order(2, 16), 0), InvalidSnapshot),
        (
            "qty above maximum",
            |s| put64(s, order(2, 16), MAX_ORDER_QTY + 1),
            InvalidSnapshot,
        ),
        (
            "price below the window",
            |s| put32(s, order(2, 4), BASE - 1),
            InvalidSnapshot,
        ),
        (
            "price above the window",
            |s| put32(s, order(5, 4), BASE + NUM_TICKS as u32),
            InvalidSnapshot,
        ),
        (
            "duplicate ID, same side",
            |s| put32(s, order(2, 8), 1),
            InvalidSnapshot,
        ),
        (
            "duplicate ID, other side",
            |s| put32(s, order(5, 8), 1),
            InvalidSnapshot,
        ),
        (
            "bids ascending",
            |s| put32(s, order(2, 4), BASE + 101),
            SnapshotCanonicalOrder,
        ),
        (
            "asks descending",
            |s| put32(s, order(5, 4), BASE + 103),
            SnapshotCanonicalOrder,
        ),
        (
            "ask before the bids",
            |s| s[order(0, 0)] = 1,
            SnapshotCanonicalOrder,
        ),
        (
            "bid after the asks",
            |s| s[order(5, 0)] = 0,
            SnapshotCanonicalOrder,
        ),
        (
            "locked spread",
            |s| put32(s, order(3, 4), BASE + 100),
            SnapshotCrossedBook,
        ),
        (
            "crossed spread",
            |s| put32(s, order(3, 4), BASE + 98),
            SnapshotCrossedBook,
        ),
    ];
    let (snapshot, batch) = small_warm();
    for (name, mutate, want) in cases {
        let mut bad = snapshot.clone();
        mutate(&mut bad);
        assert_eq!(all_engines(&rerooted(&bad, &batch)), Err(*want), "{name}");
    }

    // Boundary values of the same rules are accepted.
    let accepted: &[(&str, Mutation)] = &[
        ("lowest and highest tick", |s| {
            put32(s, order(2, 4), BASE);
            put32(s, order(5, 4), BASE + NUM_TICKS as u32 - 1);
        }),
        ("largest order", |s| {
            put32(s, order(0, 8), u32::MAX - 1);
            put32(s, order(0, 12), u32::MAX);
            put64(s, order(0, 16), MAX_ORDER_QTY);
        }),
        ("one-tick spread", |s| {
            put32(s, order(3, 4), BASE + 101);
            put32(s, order(4, 4), BASE + 101);
        }),
        ("per-order commitments before the batch", |s| s[88] = 1),
    ];
    for (name, mutate) in accepted {
        let mut good = snapshot.clone();
        mutate(&mut good);
        assert!(all_engines(&rerooted(&good, &batch)).is_ok(), "{name}");
    }
}

#[test]
fn truncated_padded_and_misframed_inputs_are_rejected() {
    use DecodeError::*;
    let (snapshot, batch) = small_warm();
    let warm = encode_warm_input(&snapshot, &batch);

    for len in 0..warm.len() {
        let want = if len < WARM_HEADER_BYTES {
            TooShort
        } else {
            LengthMismatch
        };
        assert_eq!(all_engines(&warm[..len]), Err(want), "len={len}");
    }
    let mut trailing = warm.clone();
    trailing.push(0);
    assert_eq!(all_engines(&trailing), Err(LengthMismatch));

    // The lengths still add up, but the split is one byte off in either direction.
    for snapshot_len in [snapshot.len() - 1, snapshot.len() + 1] {
        let batch_len = snapshot.len() + batch.len() - snapshot_len;
        let mut bad = warm.clone();
        bad[..WARM_HEADER_BYTES].copy_from_slice(&WarmInput::encode_header(
            snapshot_len as u32,
            batch_len as u32,
        ));
        assert!(all_engines(&bad).is_err(), "snapshot_len={snapshot_len}");
    }
    let mut wrapping = warm.clone();
    wrapping[..WARM_HEADER_BYTES].copy_from_slice(&WarmInput::encode_header(u32::MAX, u32::MAX));
    assert_eq!(all_engines(&wrapping), Err(LengthMismatch));

    // A stateless batch is not a warm input, and a warm input is not a stateless batch.
    assert_eq!(all_engines(&batch), Err(BadMagic));
    assert_eq!(
        clob_core::execute_batch_slab::<PureKeccak256>(&warm, None),
        Err(BadMagic)
    );
}

#[test]
fn shared_pre_state_tampers_always_reach_digest_check() {
    let (base_snapshot, batch) = small_warm();
    let cases: &[(&str, u32, u64)] = &[
        ("qty=1", 7, 1),
        ("qty=64", 7, 64),
        ("qty=MAX, trader=1", 1, MAX_ORDER_QTY),
        ("qty=MAX, trader=2", 2, MAX_ORDER_QTY),
    ];
    for &(label, trader_id, qty) in cases {
        let mut snapshot = base_snapshot.clone();
        snapshot[SNAPSHOT_HEADER_BYTES + 12..SNAPSHOT_HEADER_BYTES + 16]
            .copy_from_slice(&trader_id.to_le_bytes());
        snapshot[SNAPSHOT_HEADER_BYTES + 16..SNAPSHOT_HEADER_BYTES + 24]
            .copy_from_slice(&qty.to_le_bytes());
        let warm = rerooted(&snapshot, &batch);
        assert!(all_engines(&warm).is_ok(), "honest {label}");

        let tampers = framing::pre_state_tampers(&warm).expect(label);
        assert_eq!(tampers.len(), 2, "{label}");
        for tamper in tampers {
            assert_eq!(
                all_engines(&tamper.raw),
                Err(DecodeError::PreStateRootMismatch),
                "{label} ({}: {})",
                tamper.control,
                tamper.mutation
            );
        }
    }

    // Reproducer from a real generated chain whose first resting order has qty = 1.
    let warmup_orders = generate_orders_from_seq(Workload::Balanced, 256, 103, BASE, 0);
    let batch0 = encode_batch(&header(&warmup_orders, 0, 0, GENESIS_ROOT), &warmup_orders);
    let step0 = run_cold(&batch0);
    let next_orders = generate_orders_from_seq(
        Workload::Balanced,
        64,
        103_u64.wrapping_add(1),
        BASE,
        step0.output.ending_seq,
    );
    let batch1 = encode_batch(
        &header(
            &next_orders,
            0,
            step0.output.ending_seq,
            step0.output.state_root,
        ),
        &next_orders,
    );
    let warm_seed103 = encode_warm_input(&step0.snapshot, &batch1);
    let tampers = framing::pre_state_tampers(&warm_seed103).expect("seed 103 tampers");
    for tamper in tampers {
        assert_eq!(
            all_engines(&tamper.raw),
            Err(DecodeError::PreStateRootMismatch),
            "seed=103 ({}: {})",
            tamper.control,
            tamper.mutation
        );
    }
}
