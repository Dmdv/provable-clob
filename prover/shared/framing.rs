//! Host-side framing checks of the public guest input, shared by all four prover runners.
//!
//! A guest cannot see the public input length, so whoever verifies a proof has to check it. The
//! wire constants are restated here instead of imported, which keeps the runners independent of
//! `clob-core`'s own decoder.
//!
//! Two inputs are accepted: a stateless `CLOB` batch, and a warm `CLBW` frame, which carries a
//! `CLOB_STATE_V1` book snapshot in front of the batch that continues it.

use std::fmt::Write as _;

/// Canonical batch framing (`clob_core::{WIRE_MAGIC, HEADER_BYTES, ORDER_BYTES}`).
const BATCH_MAGIC: &[u8] = b"CLOB";
pub const BATCH_HEADER_BYTES: usize = 64;
const BATCH_ORDER_BYTES: u64 = 32;
const PREV_STATE_ROOT_OFFSET: usize = 32;

/// Warm framing (`clob_core::{WARM_MAGIC, WARM_VERSION, WARM_HEADER_BYTES}`).
const WARM_MAGIC: &[u8] = b"CLBW";
const WARM_VERSION: u16 = 1;
const WARM_HEADER_BYTES: usize = 16;

/// Snapshot framing (`clob_core::{SNAPSHOT_MAGIC, SNAPSHOT_HEADER_BYTES, SNAPSHOT_ORDER_BYTES}`).
const SNAPSHOT_MAGIC: &[u8] = b"CLOB_STATE_V1\0\0\0";
const SNAPSHOT_HEADER_BYTES: usize = 96;
const SNAPSHOT_ORDER_BYTES: u64 = 24;
const SNAPSHOT_ORDER_TRADER_OFFSET: usize = 12;
const SNAPSHOT_ORDER_QTY_OFFSET: usize = 16;
const MAX_RESTING_ORDERS: u32 = 1_024;
const MAX_ORDER_QTY: u64 = 1u64 << 40;

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn u64_at(bytes: &[u8], off: usize) -> u64 {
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

/// Checks that `raw` is exactly one canonical input, stateless or warm, and returns the order count
/// of its batch.
pub fn validate_raw_batch_framing(raw: &[u8], max_input_size: u64) -> Result<u32, String> {
    let len = raw.len() as u64;
    if len > max_input_size {
        return Err(format!(
            "batch is {len} bytes, above max_input_size {max_input_size}"
        ));
    }
    if !raw.starts_with(WARM_MAGIC) {
        return validate_batch(raw);
    }

    if raw.len() < WARM_HEADER_BYTES {
        return Err(format!(
            "warm input is {len} bytes, shorter than the {WARM_HEADER_BYTES}-byte frame header"
        ));
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != WARM_VERSION || raw[6..8] != [0, 0] {
        return Err(format!(
            "unsupported warm frame: version {version}, reserved {:?}",
            &raw[6..8]
        ));
    }
    let (snapshot_len, batch_len) = (u32_at(raw, 8), u32_at(raw, 12));
    let want = WARM_HEADER_BYTES as u64 + u64::from(snapshot_len) + u64::from(batch_len);
    if len != want {
        return Err(format!(
            "warm input is {len} bytes, but snapshot_len {snapshot_len} and batch_len {batch_len} require exactly {want}"
        ));
    }
    let (snapshot, batch) = raw[WARM_HEADER_BYTES..].split_at(snapshot_len as usize);
    validate_snapshot(snapshot)?;
    validate_batch(batch)
}

fn validate_batch(batch: &[u8]) -> Result<u32, String> {
    let len = batch.len() as u64;
    if batch.len() < BATCH_HEADER_BYTES {
        return Err(format!(
            "batch is {len} bytes, shorter than the {BATCH_HEADER_BYTES}-byte header"
        ));
    }
    if !batch.starts_with(BATCH_MAGIC) {
        return Err("batch does not start with the CLOB magic".into());
    }
    let order_count = u32_at(batch, 12);
    let want = BATCH_HEADER_BYTES as u64 + u64::from(order_count) * BATCH_ORDER_BYTES;
    if len != want {
        return Err(format!(
            "batch is {len} bytes, but order_count {order_count} requires exactly {want}"
        ));
    }
    Ok(order_count)
}

fn validate_snapshot(snapshot: &[u8]) -> Result<(), String> {
    let len = snapshot.len() as u64;
    if snapshot.len() < SNAPSHOT_HEADER_BYTES {
        return Err(format!(
            "snapshot is {len} bytes, shorter than the {SNAPSHOT_HEADER_BYTES}-byte header"
        ));
    }
    if !snapshot.starts_with(SNAPSHOT_MAGIC) {
        return Err("snapshot does not start with the CLOB_STATE_V1 magic".into());
    }
    if snapshot[88] > 1 || snapshot[89..SNAPSHOT_HEADER_BYTES].iter().any(|&b| b != 0) {
        return Err("snapshot header has an unknown commit_mode or reserved bits".into());
    }
    let active_orders = u32_at(snapshot, 52);
    let want = SNAPSHOT_HEADER_BYTES as u64 + u64::from(active_orders) * SNAPSHOT_ORDER_BYTES;
    if active_orders > MAX_RESTING_ORDERS || len != want {
        return Err(format!(
            "snapshot is {len} bytes, but active_orders {active_orders} (at most {MAX_RESTING_ORDERS}) requires exactly {want}"
        ));
    }
    Ok(())
}

/// Snapshot length of a warm input, or `None` for a stateless batch.
fn snapshot_len(raw: &[u8]) -> Option<usize> {
    raw.starts_with(WARM_MAGIC).then(|| u32_at(raw, 8) as usize)
}

/// Offset of the 64-byte batch header inside a validated input.
fn batch_offset(raw: &[u8]) -> usize {
    snapshot_len(raw).map_or(0, |len| WARM_HEADER_BYTES + len)
}

/// Offset of order 0's `seq` field inside a validated input, or `None` for an empty batch.
pub fn order0_seq_offset(raw: &[u8]) -> Option<usize> {
    let seq_off = batch_offset(raw) + BATCH_HEADER_BYTES;
    (seq_off < raw.len()).then_some(seq_off)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// What a result row reports about the pre-state of a validated input.
pub struct PreState {
    /// `stateless` (starts from an empty book) or `warm` (authenticates a snapshot).
    pub input_kind: &'static str,
    /// Resting orders in the snapshot.
    pub resting_before: u32,
    /// The batch's `prev_state_root`. In a chain it equals the previous proof's `state_root`.
    pub prev_state_root: String,
}

pub fn pre_state(raw: &[u8]) -> PreState {
    let root = batch_offset(raw) + PREV_STATE_ROOT_OFFSET;
    let (input_kind, resting_before) = match snapshot_len(raw) {
        None => ("stateless", 0),
        Some(_) => ("warm", u32_at(raw, WARM_HEADER_BYTES + 52)),
    };
    PreState {
        input_kind,
        resting_before,
        prev_state_root: hex(&raw[root..root + 32]),
    }
}

/// One flipped bit of a warm pre-state that the guest itself has to reject.
pub struct PreStateTamper {
    pub control: &'static str,
    pub mutation: String,
    /// The mutated raw input. Its framing is still valid.
    pub raw: Vec<u8>,
}

/// The pre-state tamper controls of a validated input; none for a stateless batch.
///
/// Both flip one bit while preserving a well-formed frame and a structurally valid canonical
/// snapshot across every in-range resting order (`1..=MAX_ORDER_QTY`, `trader_id != 0`), so
/// nothing but the digest comparison inside the guest can tell them from an honest input.
pub fn pre_state_tampers(raw: &[u8]) -> Result<Vec<PreStateTamper>, String> {
    let Some(snapshot_len) = snapshot_len(raw) else {
        return Ok(Vec::new());
    };
    if snapshot_len < SNAPSHOT_HEADER_BYTES + SNAPSHOT_ORDER_BYTES as usize {
        return Err("the snapshot has no resting order to tamper with".into());
    }
    let order0 = WARM_HEADER_BYTES + SNAPSHOT_HEADER_BYTES;
    let trader_off = order0 + SNAPSHOT_ORDER_TRADER_OFFSET;
    let qty_off = order0 + SNAPSHOT_ORDER_QTY_OFFSET;
    let trader_id = u32_at(raw, trader_off);
    let qty_val = u64_at(raw, qty_off);
    if qty_val == 0 || qty_val > MAX_ORDER_QTY {
        return Err(format!(
            "first resting order has out-of-range qty {qty_val} (expected 1..={MAX_ORDER_QTY})"
        ));
    }
    if trader_id == 0 {
        return Err("first resting order has invalid trader_id 0".into());
    }

    // Keep the mutated resting order structurally valid so rejection must come from the
    // `prev_state_root` digest comparison rather than `SnapshotOrder::decode`:
    // - `2 <= qty < MAX_ORDER_QTY`: flip qty bit 0 (`^= 1`) stays in `2..MAX_ORDER_QTY`.
    // - `qty == 1`: flip qty bit 1 (`^= 2`, `1 -> 3`) avoids zeroing qty.
    // - `qty == MAX_ORDER_QTY` (`2^40`): no single-bit flip of qty stays in `1..=2^40`, so flip
    //   a non-zero-preserving bit of `trader_id` (`^= 2` when `1`, else `^= 1`).
    let (order_off, order_mask, order_field) = if qty_val == 1 {
        (qty_off, 2u8, "first resting order, qty")
    } else if qty_val == MAX_ORDER_QTY {
        let mask = if trader_id == 1 { 2u8 } else { 1u8 };
        (trader_off, mask, "first resting order, trader_id")
    } else {
        (qty_off, 1u8, "first resting order, qty")
    };

    let root = batch_offset(raw) + PREV_STATE_ROOT_OFFSET;
    Ok([
        (
            "tamper_snapshot_order_bit",
            order_off,
            order_mask,
            order_field,
        ),
        (
            "tamper_prev_state_root_bit",
            root,
            1u8,
            "prev_state_root byte 0",
        ),
    ]
    .into_iter()
    .map(|(control, offset, mask, field)| {
        let mut raw = raw.to_vec();
        raw[offset] ^= mask;
        PreStateTamper {
            control,
            mutation: format!("warm input byte {offset} ^= {mask} ({field})"),
            raw,
        }
    })
    .collect())
}

/// How the guest ended when it was run on a tampered input.
pub struct GuestRun {
    pub panicked: bool,
    pub outputs: Vec<u8>,
}

impl GuestRun {
    /// Only a guest panic without any output counts as a rejection. A run that the tracer cannot
    /// finish is an error of the control, not a verdict of the guest.
    pub fn rejected(&self) -> bool {
        self.panicked && self.outputs.iter().all(|&b| b == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonical batch with `orders` zeroed order records.
    fn batch(orders: u32) -> Vec<u8> {
        let mut raw = vec![0u8; 64 + 32 * orders as usize];
        raw[..4].copy_from_slice(b"CLOB");
        raw[12..16].copy_from_slice(&orders.to_le_bytes());
        raw[32..64].fill(0xab);
        raw
    }

    fn snapshot(resting: u32) -> Vec<u8> {
        let mut raw = vec![0u8; 96 + 24 * resting as usize];
        raw[..13].copy_from_slice(b"CLOB_STATE_V1");
        raw[52..56].copy_from_slice(&resting.to_le_bytes());
        for i in 0..resting as usize {
            let off = 96 + 24 * i;
            raw[off + 8..off + 12].copy_from_slice(&((i as u32) + 1).to_le_bytes());
            raw[off + 12..off + 16].copy_from_slice(&1u32.to_le_bytes());
            raw[off + 16..off + 24].copy_from_slice(&64u64.to_le_bytes());
        }
        raw
    }

    fn frame(snapshot: &[u8], batch: &[u8]) -> Vec<u8> {
        let mut raw = b"CLBW\x01\0\0\0".to_vec();
        raw.extend_from_slice(&(snapshot.len() as u32).to_le_bytes());
        raw.extend_from_slice(&(batch.len() as u32).to_le_bytes());
        raw.extend_from_slice(snapshot);
        raw.extend_from_slice(batch);
        raw
    }

    #[test]
    fn warm_framing_accepts_only_exact_canonical_inputs() {
        for (resting, orders) in [(0, 0), (0, 3), (1, 0), (79, 256), (1_024, 1_024)] {
            let raw = frame(&snapshot(resting), &batch(orders));
            assert_eq!(validate_raw_batch_framing(&raw, 65_536), Ok(orders));
        }

        let raw = frame(&snapshot(2), &batch(2));
        for len in 0..raw.len() {
            assert!(
                validate_raw_batch_framing(&raw[..len], 65_536).is_err(),
                "len={len}"
            );
        }
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(validate_raw_batch_framing(&trailing, 65_536).is_err());
        assert_eq!(validate_raw_batch_framing(&raw, raw.len() as u64), Ok(2));
        assert!(validate_raw_batch_framing(&raw, raw.len() as u64 - 1).is_err());
    }

    #[test]
    fn warm_framing_rejects_every_malformed_header() {
        let raw = frame(&snapshot(2), &batch(2));
        let batch_off = 16 + 96 + 2 * 24;
        // Frame: magic, version, reserved, both lengths. Snapshot: magic, active_orders,
        // commit_mode 2, reserved. Batch: magic, order_count.
        for (byte, bit) in [
            (0, 1),
            (4, 1),
            (5, 1),
            (6, 1),
            (7, 0x80),
            (8, 1),
            (12, 1),
            (11, 0x80),
            (15, 0x80),
            (16, 1),
            (16 + 15, 1),
            (16 + 52, 1),
            (16 + 55, 0x80),
            (16 + 88, 2),
            (16 + 89, 1),
            (16 + 95, 0x80),
            (batch_off, 1),
            (batch_off + 12, 1),
            (batch_off + 15, 0x80),
        ] {
            let mut bad = raw.clone();
            bad[byte] ^= bit;
            assert!(
                validate_raw_batch_framing(&bad, 65_536).is_err(),
                "byte {byte} ^ {bit:#x}"
            );
        }

        // The total is right, but the split between snapshot and batch is not.
        for shift in [-24i64, -1, 1, 24, 32] {
            let mut bad = raw.clone();
            let snap_len = u32::try_from(144 + shift).unwrap();
            let batch_len = u32::try_from(128 - shift).unwrap();
            bad[8..12].copy_from_slice(&snap_len.to_le_bytes());
            bad[12..16].copy_from_slice(&batch_len.to_le_bytes());
            assert!(
                validate_raw_batch_framing(&bad, 65_536).is_err(),
                "shift {shift}"
            );
        }
        // Consistent lengths cannot smuggle in more orders than a book holds.
        let oversized = frame(&snapshot(1_025), &batch(1));
        assert!(validate_raw_batch_framing(&oversized, 65_536).is_err());
        // Nested frames are not batches.
        assert!(validate_raw_batch_framing(&frame(&snapshot(1), &raw), 65_536).is_err());
    }

    #[test]
    fn offsets_and_pre_state_follow_the_snapshot() {
        let cold = batch(1);
        assert_eq!(order0_seq_offset(&cold), Some(64));
        assert_eq!(order0_seq_offset(&batch(0)), None);
        let state = pre_state(&cold);
        assert_eq!((state.input_kind, state.resting_before), ("stateless", 0));
        assert_eq!(state.prev_state_root, "ab".repeat(32));

        let warm = frame(&snapshot(3), &batch(1));
        assert_eq!(order0_seq_offset(&warm), Some(16 + 96 + 3 * 24 + 64));
        assert_eq!(order0_seq_offset(&frame(&snapshot(3), &batch(0))), None);
        let state = pre_state(&warm);
        assert_eq!((state.input_kind, state.resting_before), ("warm", 3));
        assert_eq!(state.prev_state_root, "ab".repeat(32));
    }

    #[test]
    fn pre_state_tampers_flip_one_bit_and_keep_the_framing_valid() {
        let warm = frame(&snapshot(3), &batch(1));
        let tampers = pre_state_tampers(&warm).expect("warm input");
        let changed: Vec<(&str, Vec<usize>)> = tampers
            .iter()
            .map(|t| {
                assert_eq!(validate_raw_batch_framing(&t.raw, 65_536), Ok(1));
                let bytes = (0..warm.len()).filter(|&i| t.raw[i] != warm[i]).collect();
                (t.control, bytes)
            })
            .collect();
        assert_eq!(
            changed,
            [
                ("tamper_snapshot_order_bit", vec![16 + 96 + 16]),
                ("tamper_prev_state_root_bit", vec![16 + 96 + 3 * 24 + 32]),
            ]
        );
        assert!(tampers.iter().all(|t| t.mutation.contains("^= 1")));

        // Boundary quantities keep the mutated order within `1..=MAX_ORDER_QTY` and `trader_id != 0`.
        let set_first = |trader: u32, qty: u64| {
            let mut s = snapshot(2);
            s[96 + 12..96 + 16].copy_from_slice(&trader.to_le_bytes());
            s[96 + 16..96 + 24].copy_from_slice(&qty.to_le_bytes());
            frame(&s, &batch(1))
        };

        let q1 = set_first(7, 1);
        let t1 = pre_state_tampers(&q1).expect("qty=1");
        assert_eq!(u64_at(&t1[0].raw, 16 + 96 + 16), 3);
        assert!(t1[0].mutation.contains("^= 2"));

        let qmax_t1 = set_first(1, MAX_ORDER_QTY);
        let tmax1 = pre_state_tampers(&qmax_t1).expect("qty=MAX, trader=1");
        assert_eq!(u64_at(&tmax1[0].raw, 16 + 96 + 16), MAX_ORDER_QTY);
        assert_eq!(u32_at(&tmax1[0].raw, 16 + 96 + 12), 3);
        assert!(tmax1[0].mutation.contains("trader_id"));

        let qmax_t2 = set_first(2, MAX_ORDER_QTY);
        let tmax2 = pre_state_tampers(&qmax_t2).expect("qty=MAX, trader=2");
        assert_eq!(u64_at(&tmax2[0].raw, 16 + 96 + 16), MAX_ORDER_QTY);
        assert_eq!(u32_at(&tmax2[0].raw, 16 + 96 + 12), 3);
        assert!(tmax2[0].mutation.contains("^= 1"));

        // Invalid first-order fields fail closed instead of masking a pre-existing decode error.
        assert!(pre_state_tampers(&set_first(1, 0)).is_err());
        assert!(pre_state_tampers(&set_first(1, MAX_ORDER_QTY + 1)).is_err());
        assert!(pre_state_tampers(&set_first(0, 64)).is_err());

        assert!(pre_state_tampers(&batch(1)).expect("stateless").is_empty());
        assert!(pre_state_tampers(&frame(&snapshot(0), &batch(1))).is_err());
    }

    #[test]
    fn only_a_panic_without_output_counts_as_a_guest_rejection() {
        let run = |panicked, outputs: &[u8]| GuestRun {
            panicked,
            outputs: outputs.to_vec(),
        };
        assert!(run(true, &[]).rejected());
        assert!(run(true, &[0; 96]).rejected());
        assert!(!run(false, &[]).rejected());
        assert!(!run(false, &[7; 96]).rejected());
        assert!(!run(true, &[0, 1]).rejected());
    }
}
