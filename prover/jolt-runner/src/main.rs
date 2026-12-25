//! Fresh-process `a16z/jolt@708e6a05` prime-field CPU (Dory) prover, verifier,
//! and CLOB tamper negative-control harness for `provable-clob`.
//!
//! Scope note:
//! Runs Jolt prime-field CPU (Dory, non-ZK default configuration) on 100% synthetic,
//! deterministic, public order-flow fixtures only.

extern crate jolt_inlines_blake3;
extern crate jolt_inlines_keccak256;
extern crate jolt_inlines_sha2;

use common::jolt_device::MemoryConfig;
use jolt::host::{GuestElf, JoltProgramSource, Program};
use jolt::{
    deserialize_verifier_object, preprocess_program, serialize_verifier_object,
    verifier_preprocessing_from_prover, ProgramPreprocessingMode, ProofTranscript, RV64IMACProof,
    VerifierField, VerifierPCS, VerifierTranscript, VerifierVC, F, PCS,
};
use jolt_program::execution::TraceInputs;
use jolt_prover::{JoltBackend, ProverConfig};
use jolt_witness::{JoltVmWitnessConfig, JoltVmWitnessInputs, TraceBackend as WitnessTraceBackend};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Instant;
use tracer::TracerBackend;

/// Exact native `BatchOutput` length (`clob_core::OUTPUT_BYTES`).
const EXPECTED_OUTPUT_BYTES: usize = 96;
/// Canonical batch framing (`clob_core::{WIRE_MAGIC, HEADER_BYTES, ORDER_BYTES}`).
const BATCH_MAGIC: &[u8] = b"CLOB";
const BATCH_HEADER_BYTES: usize = 64;
const BATCH_ORDER_BYTES: u64 = 32;

struct Cli {
    guest_dir: PathBuf,
    fixture_dir: PathBuf,
    expected_output: Option<PathBuf>,
    max_trace_length: Option<usize>,
    run_negatives: bool,
}

fn parse_cli() -> Result<Cli, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut guest_dir: Option<PathBuf> = None;
    let mut fixture_dir: Option<PathBuf> = None;
    let mut expected_output: Option<PathBuf> = None;
    let mut max_trace_length: Option<usize> = None;
    let mut run_negatives = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--guest" => {
                i += 1;
                guest_dir = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --guest")?,
                ));
            }
            "--fixture" => {
                i += 1;
                fixture_dir = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --fixture")?,
                ));
            }
            "--expected-output" => {
                i += 1;
                expected_output = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --expected-output")?,
                ));
            }
            "--max-trace-length" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing value for --max-trace-length")?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-trace-length: {e}"))?;
                max_trace_length = Some(v);
            }
            "--run-negatives" => run_negatives = true,
            other => return Err(format!("unknown flag {other}")),
        }
        i += 1;
    }

    Ok(Cli {
        guest_dir: guest_dir.ok_or("missing --guest <dir>")?,
        fixture_dir: fixture_dir.ok_or("missing --fixture <dir>")?,
        expected_output,
        max_trace_length,
        run_negatives,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn peak_rss_bytes() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return 0;
    }
    #[cfg(target_os = "macos")]
    {
        usage.ru_maxrss as u64
    }
    #[cfg(not(target_os = "macos"))]
    {
        (usage.ru_maxrss as u64) * 1024
    }
}

/// Checks that `batch_raw` is exactly one canonical batch and returns its order count.
fn validate_raw_batch_framing(batch_raw: &[u8], max_input_size: u64) -> Result<u32, String> {
    let len = batch_raw.len() as u64;
    if batch_raw.len() < BATCH_HEADER_BYTES {
        return Err(format!(
            "batch is {len} bytes, shorter than the {BATCH_HEADER_BYTES}-byte header"
        ));
    }
    if len > max_input_size {
        return Err(format!(
            "batch is {len} bytes, above max_input_size {max_input_size}"
        ));
    }
    if &batch_raw[..4] != BATCH_MAGIC {
        return Err("batch does not start with the CLOB magic".into());
    }
    let order_count =
        u32::from_le_bytes([batch_raw[12], batch_raw[13], batch_raw[14], batch_raw[15]]);
    let want = BATCH_HEADER_BYTES as u64 + u64::from(order_count) * BATCH_ORDER_BYTES;
    if len != want {
        return Err(format!(
            "batch is {len} bytes, but order_count {order_count} requires exactly {want}"
        ));
    }
    Ok(order_count)
}

/// Decodes the leading Postcard varint length of `&[u8]` as `(prefix_bytes, payload_len)`.
/// Returns `None` if it is unterminated, overflows `u64` or is not minimally encoded.
fn postcard_len_prefix(input_bin: &[u8]) -> Option<(usize, u64)> {
    let mut len = 0u64;
    for (idx, &byte) in input_bin.iter().take(10).enumerate() {
        let bits = u64::from(byte & 0x7f);
        let shift = 7 * idx as u32;
        if (bits << shift) >> shift != bits {
            return None;
        }
        len |= bits << shift;
        if byte & 0x80 == 0 {
            return (idx == 0 || byte != 0).then_some((idx + 1, len));
        }
    }
    None
}

/// Checks that `input_bin` is exactly one Postcard `&[u8]` holding one canonical batch and
/// returns its order count.
fn validate_postcard_batch_framing(input_bin: &[u8], max_input_size: u64) -> Result<u32, String> {
    let len = input_bin.len() as u64;
    if len > max_input_size {
        return Err(format!(
            "input is {len} bytes, above max_input_size {max_input_size}"
        ));
    }
    let (prefix_bytes, payload_len) = postcard_len_prefix(input_bin)
        .ok_or("input does not start with a canonical Postcard length prefix")?;
    let payload = &input_bin[prefix_bytes..];
    if payload.len() as u64 != payload_len {
        return Err(format!(
            "Postcard prefix claims {payload_len} payload bytes, but {} follow",
            payload.len()
        ));
    }
    validate_raw_batch_framing(payload, max_input_size)
}

/// Offset of order 0's `seq` field inside `input.bin`, or `None` for an empty batch.
fn order0_seq_input_offset(input_bin: &[u8]) -> Option<usize> {
    let (prefix_bytes, _) = postcard_len_prefix(input_bin)?;
    let seq_off = prefix_bytes + BATCH_HEADER_BYTES;
    (seq_off < input_bin.len()).then_some(seq_off)
}

fn check_native_parity(
    actual_outputs: &[u8],
    expected_output: Option<&[u8]>,
    panicked: bool,
) -> Result<Option<bool>, String> {
    if panicked {
        return Err("guest panicked during tracing".into());
    }
    match expected_output {
        Some(exp) => {
            if exp.len() != EXPECTED_OUTPUT_BYTES {
                return Err(format!(
                    "expected_output must be exactly {EXPECTED_OUTPUT_BYTES} bytes, got {}",
                    exp.len()
                ));
            }
            // The VM output buffer may extend past the 96-byte BatchOutput, but only with zeros.
            let matches = actual_outputs
                .split_at_checked(EXPECTED_OUTPUT_BYTES)
                .is_some_and(|(head, tail)| head == exp && tail.iter().all(|&b| b == 0));
            if matches {
                Ok(Some(true))
            } else {
                Err(format!(
                    "guest output mismatch vs native expected_output (got {} bytes, expected {} bytes)",
                    actual_outputs.len(),
                    exp.len()
                ))
            }
        }
        None => Ok(None),
    }
}

fn read_mem_config(guest_dir: &Path) -> Result<MemoryConfig, String> {
    let raw = fs::read_to_string(guest_dir.join("program.json"))
        .map_err(|e| format!("read program.json: {e}"))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("parse program.json: {e}"))?;
    let mc = v
        .get("mem_conf")
        .ok_or("missing mem_conf in program.json")?;
    let get_u64 = |k: &str| -> Result<u64, String> {
        mc.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("missing mem_conf.{k}"))
    };
    Ok(MemoryConfig {
        max_input_size: get_u64("max_input_size")?,
        max_output_size: get_u64("max_output_size")?,
        max_trusted_advice_size: get_u64("max_trusted_advice_size")?,
        max_untrusted_advice_size: get_u64("max_untrusted_advice_size")?,
        stack_size: get_u64("stack_size")?,
        heap_size: get_u64("heap_size")?,
        program_size: None,
    })
}

fn run(cli: &Cli) -> Result<Value, String> {
    let elf_path = cli.guest_dir.join("program.elf");
    let elf_bytes = fs::read(&elf_path).map_err(|e| format!("read {}: {e}", elf_path.display()))?;
    let elf_len = elf_bytes.len();
    let elf_sha256 = sha256_hex(&elf_bytes);

    let inputs =
        fs::read(cli.fixture_dir.join("input.bin")).map_err(|e| format!("read input.bin: {e}"))?;
    let expected_output = match &cli.expected_output {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?),
        None => None,
    };

    let mem_config = read_mem_config(&cli.guest_dir)?;
    validate_postcard_batch_framing(&inputs, mem_config.max_input_size)
        .map_err(|e| format!("input.bin: {e}"))?;
    let guest_name = cli
        .guest_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");
    let fixture_name = cli
        .fixture_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");

    let mut program_src = Program::new(guest_name);
    program_src.elf = Some(GuestElf::read(elf_path).map_err(|e| format!("GuestElf::read: {e}"))?);
    program_src.set_memory_config(mem_config);

    // 1. Build decoded JoltProgram and trace once to determine exact active rows & padded trace bound.
    let jolt_program = Arc::new(
        program_src
            .build_jolt_program()
            .map_err(|e| format!("build_jolt_program: {e}"))?,
    );
    let program_size = jolt_program
        .program_end
        .saturating_sub(common::constants::RAM_START_ADDRESS);
    let trace_mem_config = MemoryConfig {
        program_size: Some(program_size),
        ..mem_config
    };

    let t_trace = Instant::now();
    let trace = jolt_program
        .trace_with(
            &mut TracerBackend::new(),
            TraceInputs::new(inputs.clone(), Vec::new(), Vec::new(), trace_mem_config),
        )
        .map_err(|e| format!("trace_with: {e}"))?;
    let trace_ms = t_trace.elapsed().as_secs_f64() * 1e3;

    let active_rows = trace.dimensions.trace_length;
    let public_io = trace.device.clone();
    let outputs_match_native = check_native_parity(
        &public_io.outputs,
        expected_output.as_deref(),
        public_io.panic,
    )?;

    let padded_bound = cli
        .max_trace_length
        .unwrap_or_else(|| active_rows.next_power_of_two().max(1 << 14));

    // 2. Preprocess (Dory SRS + program preprocessing).
    let t_pre = Instant::now();
    let prover_pre = preprocess_program(
        &mut program_src,
        mem_config,
        padded_bound,
        ProgramPreprocessingMode::Full,
    )
    .map_err(|e| format!("preprocess_program: {e}"))?;
    let verifier_pre = verifier_preprocessing_from_prover(&prover_pre);
    let preprocess_ms = t_pre.elapsed().as_secs_f64() * 1e3;

    // 3. Witness assembly.
    let t_wit = Instant::now();
    let program_pre = prover_pre
        .program_arc()
        .ok_or("prover preprocessing missing full program")?;
    let memory_layout = prover_pre.verifier.program.memory_layout();
    let config = ProverConfig::derive_from_dimensions::<F>(
        trace.dimensions,
        memory_layout,
        prover_pre.verifier.program.min_bytecode_address(),
        prover_pre.verifier.program.program_image_len_words(),
        prover_pre.verifier.program.max_padded_trace_length(),
    )
    .map_err(|e| format!("ProverConfig::derive_from_dimensions: {e}"))?;

    let padded_rows = config.trace_length;
    let n = padded_rows.ilog2();
    let ram_k = config.ram_K;

    let witness_config = JoltVmWitnessConfig::new(n as usize, ram_k, config.one_hot_config)
        .include_trusted_advice(false)
        .include_untrusted_advice(false);
    let witness_inputs = JoltVmWitnessInputs::new(&jolt_program, &program_pre, trace);
    let witness = WitnessTraceBackend::try_new(witness_config, witness_inputs)
        .map_err(|e| format!("WitnessTraceBackend::try_new: {e}"))?;
    let witness_ms = t_wit.elapsed().as_secs_f64() * 1e3;

    // 4. Prime-field CPU (Dory) proving.
    let backend = JoltBackend::<F, PCS>::optimized();
    let t_prove = Instant::now();
    let proof = jolt_prover::dory::prove::<F, PCS, VerifierVC, ProofTranscript>(
        backend.with_witness(&witness),
        &prover_pre,
        &config,
        None,
        &public_io,
    )
    .map_err(|e| format!("dory::prove: {e}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;

    let proof_wire =
        serialize_verifier_object(&proof).map_err(|e| format!("serialize_verifier_object: {e}"))?;
    let proof_bytes = proof_wire.len();
    let proof_sha256 = sha256_hex(&proof_wire);

    // 5. Verification.
    let t_ver = Instant::now();
    jolt_verifier::verify::<VerifierField, VerifierPCS, VerifierVC, VerifierTranscript<'_>>(
        &verifier_pre,
        &public_io,
        &proof,
        None,
    )
    .map_err(|e| format!("jolt_verifier::verify: {e}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;
    let rss_bytes = peak_rss_bytes();

    // 6. Optional CLOB tamper negative controls + honest re-verification.
    let mut negatives_json = Value::Null;
    let mut negatives_all_passed = Value::Null;
    if cli.run_negatives {
        let mut rows: Vec<Value> = Vec::new();
        let mut all_ok = true;

        if public_io.outputs.len() < EXPECTED_OUTPUT_BYTES {
            return Err(format!(
                "cannot run tamper controls on {} output bytes, need {EXPECTED_OUTPUT_BYTES}",
                public_io.outputs.len()
            ));
        }

        // (1) mutated_state_root
        let mut io_root = public_io.clone();
        io_root.outputs[0] ^= 1;
        let res = jolt_verifier::verify::<
            VerifierField,
            VerifierPCS,
            VerifierVC,
            VerifierTranscript<'_>,
        >(&verifier_pre, &io_root, &proof, None);
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "mutated_state_root",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (2) mutated_fill_digest
        let mut io_fill = public_io.clone();
        io_fill.outputs[32] ^= 1;
        let res = jolt_verifier::verify::<
            VerifierField,
            VerifierPCS,
            VerifierVC,
            VerifierTranscript<'_>,
        >(&verifier_pre, &io_fill, &proof, None);
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "mutated_fill_digest",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (3) mutated_order_seq
        let mut io_seq = public_io.clone();
        let seq_off =
            order0_seq_input_offset(&io_seq.inputs).ok_or("input.bin too short for order0 seq")?;
        io_seq.inputs[seq_off] ^= 1;
        let res = jolt_verifier::verify::<
            VerifierField,
            VerifierPCS,
            VerifierVC,
            VerifierTranscript<'_>,
        >(&verifier_pre, &io_seq, &proof, None);
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "mutated_order_seq",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (4) corrupted_proof_byte (flip byte in serialized proof and attempt decode + verify)
        let mut bad_wire = proof_wire.clone();
        let mid = bad_wire.len() / 2;
        bad_wire[mid] ^= 1;
        // `rejection_stage` separates a proof that no longer decodes from one the verifier refuses.
        let (rejection_stage, error) = match deserialize_verifier_object::<RV64IMACProof>(&bad_wire)
        {
            Err(e) => ("deserialize", e.to_string()),
            Ok(bad_proof) => match jolt_verifier::verify::<
                VerifierField,
                VerifierPCS,
                VerifierVC,
                VerifierTranscript<'_>,
            >(&verifier_pre, &public_io, &bad_proof, None)
            {
                Err(e) => ("verifier", e.to_string()),
                Ok(()) => ("none", String::new()),
            },
        };
        let rejected = rejection_stage != "none";
        all_ok &= rejected;
        rows.push(json!({
            "control": "corrupted_proof_byte",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "rejection_stage": rejection_stage,
            "error": error.chars().take(180).collect::<String>(),
        }));

        // (5) flipped_panic_flag
        let mut io_panic = public_io.clone();
        io_panic.panic = !io_panic.panic;
        let res = jolt_verifier::verify::<
            VerifierField,
            VerifierPCS,
            VerifierVC,
            VerifierTranscript<'_>,
        >(&verifier_pre, &io_panic, &proof, None);
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "flipped_panic_flag",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (6) honest re-verify
        let honest = jolt_verifier::verify::<
            VerifierField,
            VerifierPCS,
            VerifierVC,
            VerifierTranscript<'_>,
        >(&verifier_pre, &public_io, &proof, None);
        let accepted = honest.is_ok();
        all_ok &= accepted;
        rows.push(json!({
            "control": "honest_original_reverify",
            "expected": "accepted",
            "actual": if accepted { "accepted" } else { "REJECTED" },
            "error": honest.err().map(|e| e.to_string()).unwrap_or_default(),
        }));

        negatives_json = json!(rows);
        negatives_all_passed = json!(all_ok);
        if !all_ok {
            return Err(format!("negative controls failed: {negatives_json}"));
        }
    }

    let rayon_threads = env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_string());
    Ok(json!({
        "disclaimer": "NON-ZK RESEARCH PROTOTYPE — synthetic public fixtures only",
        "prover": "jolt-dory-cpu",
        "jolt_rev": "708e6a0519e372065b0f504e31c85fb7fe5b5bba",
        "guest": guest_name,
        "fixture": fixture_name,
        "pcs": "dory-bn254",
        "program_mode": "full",
        "rayon_threads": rayon_threads,
        "host_os": env::consts::OS,
        "host_arch": env::consts::ARCH,
        "elf_len": elf_len,
        "program_size": program_size,
        "elf_sha256": elf_sha256,
        "active_rows": active_rows,
        "padded_rows": padded_rows,
        "n": n,
        "ram_K": ram_k,
        "outputs_match_native": outputs_match_native,
        "trace_ms": trace_ms,
        "preprocess_ms": preprocess_ms,
        "witness_ms": witness_ms,
        "prove_ms": prove_ms,
        "verify_ms": verify_ms,
        "proof_bytes": proof_bytes,
        "peak_rss_bytes": rss_bytes,
        "proof_sha256": proof_sha256,
        "negatives_all_passed": negatives_all_passed,
        "negatives": negatives_json,
    }))
}

fn main() {
    let cli = match parse_cli() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(2);
        }
    };
    match run(&cli) {
        Ok(val) => println!("{val}"),
        Err(e) => {
            eprintln!("FAILED: {e}");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_native_parity_reports_null_not_true() {
        let skipped = check_native_parity(&[0xaa, 0xbb], None, false).expect("unchecked ok");
        assert_eq!(skipped, None);
        assert_eq!(
            json!({ "outputs_match_native": skipped })["outputs_match_native"],
            Value::Null
        );
    }

    /// Nonzero `BatchOutput` bytes whose trailing `total_fee` field is zero.
    fn sample_output() -> Vec<u8> {
        let mut out: Vec<u8> = (1..=96).collect();
        out[88..].fill(0);
        out
    }

    #[test]
    fn checked_native_parity_matches_exact_and_zero_padded() {
        let exp = sample_output();
        let exact = check_native_parity(&exp, Some(&exp), false).expect("exact match");
        assert_eq!(exact, Some(true));
        assert_eq!(
            json!({ "outputs_match_native": exact })["outputs_match_native"],
            json!(true)
        );

        let mut padded = exp.clone();
        padded.resize(4096, 0);
        assert_eq!(
            check_native_parity(&padded, Some(&exp), false),
            Ok(Some(true))
        );
    }

    #[test]
    fn native_parity_requires_exactly_96_expected_bytes() {
        let out = sample_output();
        // With a zero `total_fee`, an 88-byte prefix differs from the output only in its length.
        for len in [0, 1, 88, 95] {
            assert!(
                check_native_parity(&out, Some(&out[..len]), false).is_err(),
                "len={len}"
            );
        }
        let mut long = out.clone();
        long.push(0);
        assert!(check_native_parity(&long, Some(&long), false).is_err());
    }

    #[test]
    fn native_parity_rejects_mismatch_short_trailing_and_panic() {
        let exp = sample_output();
        let mut flipped = exp.clone();
        flipped[95] ^= 1;
        assert!(check_native_parity(&flipped, Some(&exp), false).is_err());
        assert!(check_native_parity(&exp[..88], Some(&exp), false).is_err());
        let mut trailing = exp.clone();
        trailing.extend_from_slice(&[0, 1]);
        assert!(check_native_parity(&trailing, Some(&exp), false).is_err());
        assert!(check_native_parity(&exp, None, true).is_err());
        assert!(check_native_parity(&exp, Some(&exp), true).is_err());
    }

    /// Canonical batch with `orders` zeroed order records.
    fn raw_batch(orders: u32) -> Vec<u8> {
        let mut raw = vec![0u8; 64 + 32 * orders as usize];
        raw[..4].copy_from_slice(b"CLOB");
        raw[12..16].copy_from_slice(&orders.to_le_bytes());
        raw
    }

    /// Postcard `&[u8]` encoding of a payload.
    fn postcard(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut len = payload.len();
        while len >= 0x80 {
            out.push((len & 0x7f) as u8 | 0x80);
            len >>= 7;
        }
        out.push(len as u8);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn postcard_batch_framing_accepts_only_exact_canonical_batches() {
        for (orders, prefix_bytes) in [(0, 1), (1, 1), (2, 2), (64, 2), (1_024, 3)] {
            let input = postcard(&raw_batch(orders));
            assert_eq!(input.len(), prefix_bytes + 64 + 32 * orders as usize);
            assert_eq!(validate_postcard_batch_framing(&input, 65_536), Ok(orders));
        }

        let input = postcard(&raw_batch(2));
        assert!(validate_postcard_batch_framing(&input[..input.len() - 1], 65_536).is_err());
        let mut trailing = input.clone();
        trailing.push(0);
        assert!(validate_postcard_batch_framing(&trailing, 65_536).is_err());
        assert!(validate_postcard_batch_framing(&[], 65_536).is_err());
        assert!(validate_postcard_batch_framing(&[0x80; 12], 65_536).is_err());

        // A consistent prefix around a payload that disagrees with its own header.
        let raw = raw_batch(2);
        assert!(validate_postcard_batch_framing(&postcard(&raw[..96]), 65_536).is_err());
        assert!(validate_postcard_batch_framing(&postcard(&raw[..63]), 65_536).is_err());
        let mut bad_magic = raw.clone();
        bad_magic[0] ^= 1;
        assert!(validate_postcard_batch_framing(&postcard(&bad_magic), 65_536).is_err());

        assert_eq!(validate_postcard_batch_framing(&input, 130), Ok(2));
        assert!(validate_postcard_batch_framing(&input, 129).is_err());
    }

    #[test]
    fn postcard_prefix_must_be_minimal_and_fit_u64() {
        assert_eq!(postcard_len_prefix(&[0x40]), Some((1, 64)));
        assert_eq!(postcard_len_prefix(&[0x80, 0x01]), Some((2, 128)));
        assert_eq!(postcard_len_prefix(&[0xc0, 0x00]), None);
        assert_eq!(postcard_len_prefix(&[0x80]), None);
        let mut max = [0xff; 10];
        max[9] = 0x01;
        assert_eq!(postcard_len_prefix(&max), Some((10, u64::MAX)));
        max[9] = 0x02;
        assert_eq!(postcard_len_prefix(&max), None);
    }

    #[test]
    fn order0_seq_offset_follows_the_prefix_and_is_none_for_an_empty_batch() {
        assert_eq!(
            order0_seq_input_offset(&postcard(&raw_batch(1))),
            Some(1 + 64)
        );
        assert_eq!(
            order0_seq_input_offset(&postcard(&raw_batch(1_024))),
            Some(3 + 64)
        );
        assert_eq!(order0_seq_input_offset(&postcard(&raw_batch(0))), None);
    }
}
