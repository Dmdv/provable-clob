//! End-to-end checks of the fixture directories that `clob-cli generate-chain` writes.

use clob_core::{BatchHasher, BatchHeader, PureBlake3, PureKeccak256, WarmInput};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn cli(args: &[&str], out: &Path) -> (bool, String) {
    let run = Command::new(env!("CARGO_BIN_EXE_clob-cli"))
        .args(args)
        .arg("--out")
        .arg(out)
        .output()
        .expect("run clob-cli");
    let stdout = String::from_utf8(run.stdout).expect("UTF-8 summary");
    (run.status.success(), stdout)
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Checks the link between both batches and returns the resting-order count of the snapshot.
fn check_chain<H: BatchHasher>(out: &Path, warmup: u32, orders: u32) -> usize {
    let (dir_0, dir_1) = (out.join("batch0"), out.join("batch1"));
    let snapshot = read(&dir_0, "snapshot.bin");
    let state_root_0 = read(&dir_0, "expected_output.bin")[..32].to_vec();
    assert_eq!(H::digest(&snapshot)[..], state_root_0);

    let raw = read(&dir_1, "batch.raw");
    let warm = WarmInput::decode(&raw).expect("batch1/batch.raw is a warm input");
    assert_eq!(warm.snapshot, snapshot);
    let first = BatchHeader::decode(&read(&dir_0, "batch.raw")).expect("batch 0");
    let second = BatchHeader::decode(warm.batch).expect("batch 1");
    assert_eq!((first.order_count, first.start_seq), (warmup, 0));
    assert_eq!(first.prev_state_root, [0x11; 32]);
    assert_eq!(
        (second.order_count, second.start_seq),
        (orders, u64::from(warmup))
    );
    assert_eq!(second.prev_state_root[..], state_root_0);

    for dir in [&dir_0, &dir_1] {
        let raw = read(dir, "batch.raw");
        assert!(read(dir, "input.bin").ends_with(&raw));
        assert_eq!(read(dir, "expected_output.bin").len(), 96);
        assert_eq!(read(dir, "expected_output_feemul.bin").len(), 96);
        assert_eq!(read(dir, "trusted_advice.bin"), []);
        assert_eq!(read(dir, "untrusted_advice.bin"), []);
    }
    (snapshot.len() - 96) / 24
}

#[test]
fn chain_fixtures_link_batch_1_to_the_book_of_batch_0() {
    let out = scratch("chain-keccak256");
    let (ok, summary) = cli(
        &[
            "generate-chain",
            "--workload",
            "balanced",
            "--warmup-orders",
            "256",
            "--orders",
            "64",
        ],
        &out,
    );
    assert!(ok);
    let resting = check_chain::<PureKeccak256>(&out, 256, 64);
    assert!(resting > 0);
    for field in [
        format!("\"resting_before\":{resting},"),
        format!("\"snapshot_bytes\":{},", 96 + 24 * resting),
    ] {
        assert!(summary.contains(&field), "{field} not in {summary}");
    }
    // Orders of batch 0 are filled and cancelled by batch 1.
    assert!(!summary.contains("\"cross_batch_fills\":0,"));
    assert!(!summary.contains("\"cross_batch_cancels\":0,"));

    // Batch 0 is the stateless fixture that `generate` writes for the same order count.
    let stateless = scratch("chain-stateless");
    assert!(
        cli(
            &["generate", "--workload", "balanced", "--orders", "256"],
            &stateless
        )
        .0
    );
    for name in [
        "input.bin",
        "batch.raw",
        "expected_output.bin",
        "expected_output_feemul.bin",
    ] {
        assert_eq!(
            read(&stateless, name),
            read(&out.join("batch0"), name),
            "{name}"
        );
    }
}

#[test]
fn chain_fixtures_support_other_hashes_and_workloads() {
    let out = scratch("chain-blake3");
    let args = [
        "generate-chain",
        "--workload",
        "resting",
        "--warmup-orders",
        "32",
        "--orders",
        "0",
        "--hash",
        "blake3",
        "--seed",
        "7",
        "--fee-bps",
        "0",
    ];
    assert!(cli(&args, &out).0);
    check_chain::<PureBlake3>(&out, 32, 0);
}

#[test]
fn chain_arguments_are_mandatory_and_checked() {
    let out = scratch("chain-usage");
    for args in [
        &["generate-chain"][..],
        &["generate-chain", "--orders", "8"],
        &["generate-chain", "--warmup-orders", "8"],
        &["generate-chain", "--warmup-orders", "8", "--orders", "x"],
        &[
            "generate-chain",
            "--warmup-orders",
            "8",
            "--orders",
            "8",
            "--per-order",
            "1",
        ],
        &["chain"],
    ] {
        assert!(!cli(args, &out).0, "{args:?}");
    }
    assert!(!out.exists());
}
