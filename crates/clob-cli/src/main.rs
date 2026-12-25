//! Native CLI to generate synthetic deterministic Jolt/nullstar fixtures and verify native parity.
//!
//! All generated fixtures are 100% synthetic, deterministic, and public.

use clob_core::wire::{BatchHeader, FLAG_PER_ORDER_COMMIT, WIRE_VERSION};
use clob_core::{
    execute_batch_btreemap, execute_batch_slab, BatchHasher, PureBlake3, PureKeccak256, PureSha256,
};
use clob_ref::generator::{
    encode_batch, encode_jolt_postcard_bytes, generate_orders_from_seq, Workload, DEFAULT_BASE_TICK,
};
use clob_ref::{execute_reference, execute_reference_with_hasher};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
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
        "usage: clob-cli generate --workload <resting|balanced|sweeping> --orders <N> --out <fixture_dir> [--hash <keccak256|sha256|blake3>] [--seed <u64>] [--fee-bps <u64>] [--per-order] [--trusted-seed-byte <u8>]"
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

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("generate") {
        usage();
    }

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
        prev_state_root: [0x11; 32],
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
