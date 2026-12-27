//! Native CLI to generate synthetic deterministic Jolt/nullstar fixtures and verify native parity.
//!
//! All generated fixtures are 100% synthetic, deterministic, and public.

use clob_core::wire::{BatchHeader, FLAG_PER_ORDER_COMMIT, WIRE_VERSION};
use clob_core::{
    execute_batch_btreemap, execute_batch_slab, execute_warm_batch_btreemap,
    execute_warm_batch_slab, BTreeBook, BatchHasher, BatchOutput, OrderCmd, PureBlake3,
    PureKeccak256, PureSha256, SlabBook, MAX_SNAPSHOT_BYTES,
};
use clob_ref::generator::{
    encode_batch, encode_jolt_postcard_bytes, encode_warm_input, generate_chain_orders,
    generate_orders_from_seq, Workload, DEFAULT_BASE_TICK,
};
use clob_ref::{
    execute_reference, execute_reference_with_hasher, run_reference, run_warm_reference,
    ReferenceRun, Sha3KeccakOracle,
};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashKind {
    Keccak256,
    Sha256,
    Blake3,
}

impl HashKind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "keccak256" => Some(Self::Keccak256),
            "sha256" => Some(Self::Sha256),
            "blake3" => Some(Self::Blake3),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Keccak256 => "keccak256",
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn usage() -> ! {
    eprintln!(
        "usage: clob-cli generate --workload <resting|balanced|sweeping> --orders <N> --out <fixture_dir> [--hash <keccak256|sha256|blake3>] [--seed <u64>] [--fee-bps <u64>] [--per-order] [--trusted-seed-byte <u8>]\n       clob-cli generate-chain --workload <resting|balanced|sweeping> --warmup-orders <M> --orders <N> --out <chain_dir> [--hash <keccak256|sha256|blake3>] [--seed <u64>] [--fee-bps <u64>]"
    );
    process::exit(2);
}

fn run_with_hasher<H: BatchHasher>(
    batch_raw: &[u8],
    trusted_seed: Option<&[u8; 64]>,
    per_order: bool,
    use_keccak_oracle: bool,
) -> (clob_core::BatchOutput, clob_core::BatchOutput) {
    let slab_out = execute_batch_slab::<H>(batch_raw, trusted_seed).expect("slab execution");
    let btree_out =
        execute_batch_btreemap::<H>(batch_raw, trusted_seed).expect("btreemap execution");
    let ref_out = if use_keccak_oracle {
        execute_reference(
            batch_raw,
            trusted_seed,
            clob_core::FEE_MUL_ENABLED,
            per_order || clob_core::PER_ORDER_COMMIT_FORCED,
        )
    } else {
        execute_reference_with_hasher::<H>(
            batch_raw,
            trusted_seed,
            clob_core::FEE_MUL_ENABLED,
            per_order || clob_core::PER_ORDER_COMMIT_FORCED,
        )
    }
    .expect("reference execution");
    let ref_feemul_out = if use_keccak_oracle {
        execute_reference(
            batch_raw,
            trusted_seed,
            true,
            per_order || clob_core::PER_ORDER_COMMIT_FORCED,
        )
    } else {
        execute_reference_with_hasher::<H>(
            batch_raw,
            trusted_seed,
            true,
            per_order || clob_core::PER_ORDER_COMMIT_FORCED,
        )
    }
    .expect("reference fee-mul execution");

    assert_eq!(slab_out, ref_out, "slab vs reference parity failed");
    assert_eq!(btree_out, ref_out, "btreemap vs reference parity failed");
    (slab_out, ref_feemul_out)
}

const GENESIS_ROOT: [u8; 32] = [0x11; 32];

struct ChainArgs {
    workload: Workload,
    hash_kind: HashKind,
    warmup_orders: usize,
    orders: usize,
    out_dir: PathBuf,
    seed: u64,
    fee_bps: u64,
}

fn parse_chain_args(args: &[String]) -> Option<ChainArgs> {
    let mut workload = Workload::Balanced;
    let mut hash_kind = HashKind::Keccak256;
    let mut warmup_orders = None;
    let mut orders = None;
    let mut out_dir = None;
    let mut seed = 0xC10B_2026;
    let mut fee_bps = 30;

    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args.next()?;
        match flag.as_str() {
            "--workload" => workload = Workload::parse(value)?,
            "--hash" => hash_kind = HashKind::parse(value)?,
            "--warmup-orders" => warmup_orders = Some(value.parse().ok()?),
            "--orders" => orders = Some(value.parse().ok()?),
            "--out" => out_dir = Some(PathBuf::from(value)),
            "--seed" => seed = value.parse().ok()?,
            "--fee-bps" => fee_bps = value.parse().ok()?,
            _ => return None,
        }
    }
    Some(ChainArgs {
        workload,
        hash_kind,
        warmup_orders: warmup_orders?,
        orders: orders?,
        out_dir: out_dir?,
        seed,
        fee_bps,
    })
}

fn encode_chain_batch(
    orders: &[OrderCmd],
    start_seq: u64,
    fee_bps: u64,
    prev_state_root: [u8; 32],
) -> Vec<u8> {
    let header = BatchHeader {
        version: WIRE_VERSION,
        flags: 0,
        base_tick: DEFAULT_BASE_TICK,
        order_count: u32::try_from(orders.len()).expect("order count fits u32"),
        start_seq,
        fee_bps,
        prev_state_root,
    };
    encode_batch(&header, orders)
}

/// Writes one fixture directory: `raw` is the public input before Postcard framing.
fn write_fixture(dir: &Path, raw: &[u8], output: &BatchOutput, feemul_output: &BatchOutput) {
    fs::create_dir_all(dir).expect("create fixture dir");
    for (name, bytes) in [
        ("input.bin", &encode_jolt_postcard_bytes(raw)[..]),
        ("batch.raw", raw),
        ("trusted_advice.bin", &[]),
        ("untrusted_advice.bin", &[]),
        ("expected_output.bin", &output.to_bytes()),
        ("expected_output_feemul.bin", &feemul_output.to_bytes()),
    ] {
        fs::write(dir.join(name), bytes)
            .unwrap_or_else(|e| panic!("write {}: {e}", dir.join(name).display()));
    }
}

fn batch_summary(run: &ReferenceRun, feemul: &ReferenceRun, raw_bytes: usize) -> String {
    let out = &run.output;
    format!(
        "{{\"raw_bytes\":{raw_bytes},\"ending_seq\":{},\"fill_count\":{},\"reject_count\":{},\"total_fee_default\":{},\"total_fee_feemul\":{},\"state_root\":\"{}\",\"fill_digest\":\"{}\"}}",
        out.ending_seq,
        out.fill_count,
        out.reject_count,
        out.total_fee,
        feemul.output.total_fee,
        hex(&out.state_root),
        hex(&out.fill_digest),
    )
}

/// Generates `batch0` (cold) and `batch1` (warm, authenticating `batch0`'s snapshot).
///
/// `H` hashes in the two `clob-core` books and `O` in the independent reference.
fn generate_chain<H: BatchHasher, O: BatchHasher>(args: &ChainArgs) {
    let (first, second) = generate_chain_orders(
        args.workload,
        args.warmup_orders,
        args.orders,
        args.seed,
        DEFAULT_BASE_TICK,
    );
    let per_order = clob_core::PER_ORDER_COMMIT_FORCED;

    let batch_0 = encode_chain_batch(&first, 0, args.fee_bps, GENESIS_ROOT);
    let run_0 = run_reference::<O>(&batch_0, None, clob_core::FEE_MUL_ENABLED, per_order)
        .expect("batch 0 reference execution");
    let feemul_0 =
        run_reference::<O>(&batch_0, None, true, per_order).expect("batch 0 reference fee-mul");
    let header_0 = BatchHeader::decode(&batch_0).expect("batch 0 framing");
    let mut buf = vec![0u8; MAX_SNAPSHOT_BYTES];
    let (slab_0, snapshot_len) = SlabBook::new(DEFAULT_BASE_TICK)
        .execute_batch_and_snapshot::<H>(
            &header_0,
            &batch_0,
            None,
            buf.as_mut_slice().try_into().expect("buffer length"),
        )
        .expect("batch 0 slab execution");
    let btree_0 = BTreeBook::new(DEFAULT_BASE_TICK)
        .execute_batch_and_snapshot::<H>(&header_0, &batch_0, None)
        .expect("batch 0 btreemap execution");
    let snapshot_0 = &buf[..snapshot_len];
    assert_eq!(slab_0, run_0.output, "batch 0 slab vs reference");
    assert_eq!(btree_0.0, run_0.output, "batch 0 btreemap vs reference");
    assert_eq!(snapshot_0, run_0.snapshot, "slab snapshot vs reference");
    assert_eq!(btree_0.1, run_0.snapshot, "btreemap snapshot vs reference");
    assert_eq!(
        H::digest(snapshot_0),
        slab_0.state_root,
        "snapshot 0 is not the state root preimage"
    );

    let batch_1 = encode_chain_batch(&second, slab_0.ending_seq, args.fee_bps, slab_0.state_root);
    let warm = encode_warm_input(snapshot_0, &batch_1);
    let run_1 = run_warm_reference::<O>(&warm, clob_core::FEE_MUL_ENABLED, per_order)
        .expect("batch 1 reference execution");
    // Same input, so this output continues the default build's snapshot, whose fees are all zero.
    let feemul_1 =
        run_warm_reference::<O>(&warm, true, per_order).expect("batch 1 reference fee-mul");
    assert_eq!(
        execute_warm_batch_slab::<H>(&warm).as_ref(),
        Ok(&run_1.output),
        "batch 1 slab vs reference"
    );
    assert_eq!(
        execute_warm_batch_btreemap::<H>(&warm).as_ref(),
        Ok(&run_1.output),
        "batch 1 btreemap vs reference"
    );

    let dir_0 = args.out_dir.join("batch0");
    write_fixture(&dir_0, &batch_0, &run_0.output, &feemul_0.output);
    fs::write(dir_0.join("snapshot.bin"), snapshot_0).expect("write snapshot.bin");
    write_fixture(
        &args.out_dir.join("batch1"),
        &warm,
        &run_1.output,
        &feemul_1.output,
    );

    let resting = |snapshot: &[u8]| {
        clob_core::SnapshotHeader::decode(snapshot)
            .expect("own snapshot")
            .active_orders
    };
    println!(
        "{{\"workload\":\"{}\",\"hash\":\"{}\",\"warmup_orders\":{},\"orders\":{},\"resting_before\":{},\"resting_after\":{},\"snapshot_bytes\":{},\"cross_batch_fills\":{},\"cross_batch_cancels\":{},\"batch0\":{},\"batch1\":{}}}",
        args.workload.as_str(),
        args.hash_kind.as_str(),
        args.warmup_orders,
        args.orders,
        resting(snapshot_0),
        resting(&run_1.snapshot),
        snapshot_len,
        run_1.carried_fills,
        run_1.carried_cancels,
        batch_summary(&run_0, &feemul_0, batch_0.len()),
        batch_summary(&run_1, &feemul_1, warm.len()),
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("generate") => generate(&args),
        Some("generate-chain") => {
            let args = parse_chain_args(&args[1..]).unwrap_or_else(|| usage());
            match args.hash_kind {
                HashKind::Keccak256 => generate_chain::<PureKeccak256, Sha3KeccakOracle>(&args),
                HashKind::Sha256 => generate_chain::<PureSha256, PureSha256>(&args),
                HashKind::Blake3 => generate_chain::<PureBlake3, PureBlake3>(&args),
            }
        }
        _ => usage(),
    }
}

fn generate(args: &[String]) {
    let mut workload = Workload::Balanced;
    let mut hash_kind = HashKind::Keccak256;
    let mut orders_n: usize = 64;
    let mut out_dir: Option<PathBuf> = None;
    let mut seed: u64 = 0xC10B_2026;
    let mut fee_bps: u64 = 30;
    let mut per_order = false;
    let mut trusted_seed_byte: Option<u8> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--workload" => {
                i += 1;
                workload = args
                    .get(i)
                    .and_then(|s| Workload::parse(s))
                    .unwrap_or_else(|| usage());
            }
            "--hash" => {
                i += 1;
                hash_kind = args
                    .get(i)
                    .and_then(|s| HashKind::parse(s))
                    .unwrap_or_else(|| usage());
            }
            "--orders" => {
                i += 1;
                orders_n = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--out" => {
                i += 1;
                out_dir = args.get(i).map(PathBuf::from);
            }
            "--seed" => {
                i += 1;
                seed = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--fee-bps" => {
                i += 1;
                fee_bps = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage());
            }
            "--per-order" => {
                per_order = true;
            }
            "--trusted-seed-byte" => {
                i += 1;
                trusted_seed_byte = Some(
                    args.get(i)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or_else(|| usage()),
                );
            }
            _ => usage(),
        }
        i += 1;
    }

    let out_dir = out_dir.unwrap_or_else(|| usage());
    fs::create_dir_all(&out_dir).expect("create fixture dir");

    let orders = generate_orders_from_seq(workload, orders_n, seed, DEFAULT_BASE_TICK, 0);
    let flags = if per_order { FLAG_PER_ORDER_COMMIT } else { 0 };
    let header = BatchHeader {
        version: WIRE_VERSION,
        flags,
        base_tick: DEFAULT_BASE_TICK,
        order_count: orders.len() as u32,
        start_seq: 0,
        fee_bps,
        prev_state_root: GENESIS_ROOT,
    };
    let batch_raw = encode_batch(&header, &orders);
    let input_postcard = encode_jolt_postcard_bytes(&batch_raw);
    let trusted_seed = trusted_seed_byte.map(|b| [b; 64]);

    let (slab_out, ref_feemul_out) = match hash_kind {
        HashKind::Keccak256 => {
            run_with_hasher::<PureKeccak256>(&batch_raw, trusted_seed.as_ref(), per_order, true)
        }
        HashKind::Sha256 => {
            run_with_hasher::<PureSha256>(&batch_raw, trusted_seed.as_ref(), per_order, false)
        }
        HashKind::Blake3 => {
            run_with_hasher::<PureBlake3>(&batch_raw, trusted_seed.as_ref(), per_order, false)
        }
    };

    fs::write(out_dir.join("input.bin"), &input_postcard).expect("write input.bin");
    fs::write(out_dir.join("batch.raw"), &batch_raw).expect("write batch.raw");
    if let Some(seed_bytes) = trusted_seed {
        // Postcard serialization of `[u8; 64]` (two `[u8; 32]` chunks in our guest wrapper) is raw 64 bytes.
        fs::write(out_dir.join("trusted_advice.bin"), seed_bytes)
            .expect("write trusted_advice.bin");
    } else {
        fs::write(out_dir.join("trusted_advice.bin"), []).expect("write empty trusted_advice.bin");
    }
    fs::write(out_dir.join("untrusted_advice.bin"), []).expect("write empty untrusted_advice.bin");
    fs::write(out_dir.join("expected_output.bin"), slab_out.to_bytes())
        .expect("write expected_output.bin");
    fs::write(
        out_dir.join("expected_output_feemul.bin"),
        ref_feemul_out.to_bytes(),
    )
    .expect("write expected_output_feemul.bin");

    println!(
        "{{\"workload\":\"{}\",\"hash\":\"{}\",\"orders\":{},\"raw_bytes\":{},\"input_bin_bytes\":{},\"ending_seq\":{},\"fill_count\":{},\"reject_count\":{},\"total_fee_default\":{},\"total_fee_feemul\":{},\"state_root\":\"{}\",\"fill_digest\":\"{}\",\"feemul_state_root\":\"{}\"}}",
        workload.as_str(),
        hash_kind.as_str(),
        orders_n,
        batch_raw.len(),
        input_postcard.len(),
        slab_out.ending_seq,
        slab_out.fill_count,
        slab_out.reject_count,
        slab_out.total_fee,
        ref_feemul_out.total_fee,
        hex(&slab_out.state_root),
        hex(&slab_out.fill_digest),
        hex(&ref_feemul_out.state_root),
    );
}
