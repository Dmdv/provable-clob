//! Fresh-process `a16z/binary-jolt@dc577ca4` (`DecodeMode::Strict`, `RV64I + Xkeccak`)
//! prover, verifier, and CLOB tamper negative-control harness for `provable-clob`.
//!
//! Scope note:
//! `a16z/binary-jolt` is an experimental, unaudited research prototype and is NOT zero-knowledge.
//! Use 100% synthetic, deterministic, public order-flow fixtures only.

#[path = "../../shared/framing.rs"]
mod framing;

use binary_jolt_arith::{Addon, Configuration, TraceExponent};
use binary_jolt_isa::DecodeMode;
use binary_jolt_prover::backend::BinaryJoltBackend;
use binary_jolt_prover::plane::BinaryJoltWitness;
use binary_jolt_prover::prover::{prove, ProverPreprocessing};
use binary_jolt_trace::{preprocess_with_configuration, trace_adapt};
use binary_jolt_verifier::admission::descriptor::rows;
use binary_jolt_verifier::admission::{Admission, DescriptorPolicy};
use binary_jolt_verifier::program::{MachineConfig, ProgramMode};
use binary_jolt_verifier::statement::{CheckedInputs, Statement};
use binary_jolt_verifier::verifier::{verify, ByteAdmission, Single, VerifyRequest};
use binary_jolt_verifier::whir::WhirBits;
use common::jolt_device::MemoryConfig;
use framing::{
    hex, order0_seq_offset, pre_state, pre_state_tampers, validate_raw_batch_framing, GuestRun,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

/// Exact native `BatchOutput` length (`clob_core::OUTPUT_BYTES`).
const EXPECTED_OUTPUT_BYTES: usize = 96;

struct Cli {
    guest_dir: PathBuf,
    fixture_dir: PathBuf,
    expected_output: Option<PathBuf>,
    config_name: String,
    trace_only: bool,
    run_negatives: bool,
}

fn parse_cli(args: &[String]) -> Result<Cli, String> {
    let mut guest_dir: Option<PathBuf> = None;
    let mut fixture_dir: Option<PathBuf> = None;
    let mut expected_output: Option<PathBuf> = None;
    let mut config_name = "rv64i_xkeccak".to_string();
    let mut trace_only = false;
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
            "--config" => {
                i += 1;
                config_name = args.get(i).ok_or("missing value for --config")?.clone();
            }
            "--trace-only" => trace_only = true,
            "--run-negatives" => run_negatives = true,
            other => return Err(format!("unknown flag {other}")),
        }
        i += 1;
    }

    if trace_only && run_negatives {
        return Err(
            "--run-negatives needs a proof and cannot be combined with --trace-only".into(),
        );
    }

    Ok(Cli {
        guest_dir: guest_dir.ok_or("missing --guest <dir>")?,
        fixture_dir: fixture_dir.ok_or("missing --fixture <dir>")?,
        expected_output,
        config_name,
        trace_only,
        run_negatives,
    })
}

fn parse_configuration(name: &str) -> Result<Configuration, String> {
    match name {
        "rv64i_xkeccak" => Ok(Configuration::RV64I.with(Addon::Xkeccak)),
        "rv64im_xkeccak" => Ok(Configuration::RV64I.with(Addon::M).with(Addon::Xkeccak)),
        "rv64i_zicclsm_xkeccak" => Ok(Configuration::RV64I
            .with(Addon::Zicclsm)
            .with(Addon::Xkeccak)),
        "rv64im_zicclsm_xkeccak" => Ok(Configuration::RV64I
            .with(Addon::M)
            .with(Addon::Zicclsm)
            .with(Addon::Xkeccak)),
        other => Err(format!(
            "unknown --config {other}; expected rv64i_xkeccak, rv64im_xkeccak, rv64i_zicclsm_xkeccak, or rv64im_zicclsm_xkeccak"
        )),
    }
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

/// Flips bit 0 of order 0's `seq`, the first byte after the 64-byte batch header.
fn flip_order0_seq(inputs: &mut [u8]) -> Result<(), String> {
    let offset = order0_seq_offset(inputs)
        .ok_or("batch.raw too short for order 0 seq mutation (empty batch N=0)")?;
    inputs[offset] ^= 1;
    Ok(())
}

fn check_native_parity(
    actual_outputs: &[u8],
    expected_output: Option<&[u8]>,
    panicked: bool,
) -> Result<Option<bool>, String> {
    if panicked {
        return Err("guest panicked (ebreak) during execution".into());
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
    let elf = fs::read(&elf_path).map_err(|e| format!("read {}: {e}", elf_path.display()))?;
    let elf_len = elf.len();
    let elf_sha256 = sha256_hex(&elf);

    let batch_raw =
        fs::read(cli.fixture_dir.join("batch.raw")).map_err(|e| format!("read batch.raw: {e}"))?;
    let expected_output = match &cli.expected_output {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?),
        None => None,
    };

    let mem_config = read_mem_config(&cli.guest_dir)?;
    validate_raw_batch_framing(&batch_raw, mem_config.max_input_size)
        .map_err(|e| format!("batch.raw: {e}"))?;
    let configuration = parse_configuration(&cli.config_name)?;
    let mode = ProgramMode::Public;
    let decode = DecodeMode::Strict;
    let machine = MachineConfig {
        program: mode,
        ..MachineConfig::default()
    };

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

    // 1. Strict decode + registered release row admission + preprocessing.
    let t_pre = Instant::now();
    let row = rows::fixture(configuration, 1 << (mode as u8))
        .map_err(|e| format!("rows::fixture({configuration}): {e}"))?;
    let admission = Admission::admit(DescriptorPolicy::release(), &row.encode())
        .map_err(|e| format!("Admission::admit(release): {e}"))?;
    let program = preprocess_with_configuration(&elf, mem_config, decode, configuration)
        .map_err(|e| format!("preprocess_with_configuration(Strict, {configuration}): {e}"))?;
    let preprocessing = ProverPreprocessing::<WhirBits>::new_descriptor(
        program.bytecode,
        program.image.clone(),
        machine,
        (),
        row.digest(),
        &admission,
        program.entry_pc,
    )
    .map_err(|e| format!("ProverPreprocessing::new_descriptor: {e}"))?;
    let preprocess_ms = t_pre.elapsed().as_secs_f64() * 1e3;

    // 2. Trace & adapt (verifies exact execution, Strict ISA, alignment, and native output parity).
    let trace_guest = |raw: &[u8]| {
        trace_adapt(
            &elf,
            raw,
            &program.memory_config,
            decode,
            preprocessing.bytecode(),
            &program.image,
            program.entry_pc,
        )
        .map_err(|e| format!("trace_adapt: {e}"))
    };
    let t_trace = Instant::now();
    let traced = trace_guest(&batch_raw)?;
    let trace_adapt_ms = t_trace.elapsed().as_secs_f64() * 1e3;

    let trace_cycles = traced.dimensions.trace_length;
    let mut execution = traced.trace;
    let padded_cycles = execution.facts.len();
    let log_t_u8 = padded_cycles.ilog2() as u8;
    let exponent = TraceExponent::try_from(u64::from(log_t_u8))
        .map_err(|e| format!("TraceExponent({log_t_u8}): {e}"))?;

    let outputs_match_native = check_native_parity(
        &traced.device.outputs,
        expected_output.as_deref(),
        traced.device.panic,
    )?;

    let pre_state = pre_state(&traced.device.inputs);
    let state_root = hex(traced.device.outputs.get(..32).unwrap_or_default());

    let mut port_calls: BTreeMap<String, usize> = BTreeMap::new();
    for cycle in &execution.ports {
        *port_calls.entry(format!("{:?}", cycle.call)).or_insert(0) += 1;
    }
    let unaligned_accesses = execution.unaligned_accesses;
    let slow_path_cycles = execution.slow_path_cycles;
    let log_k_ram = execution.log_K_ram;
    let rayon_threads = env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_string());

    if cli.trace_only {
        return Ok(json!({
            "disclaimer": "NON-ZK RESEARCH PROTOTYPE — synthetic public fixtures only",
            "prover": "binary-jolt",
            "binary_jolt_rev": "dc577ca4",
            "mode": "trace_only",
            "guest": guest_name,
            "fixture": fixture_name,
            "input_kind": pre_state.input_kind,
            "resting_before": pre_state.resting_before,
            "prev_state_root": pre_state.prev_state_root,
            "state_root": state_root,
            "configuration": configuration.to_string(),
            "decode_mode": "Strict",
            "program_mode": "Public",
            "policy": "release",
            "elf_len": elf_len,
            "elf_sha256": elf_sha256,
            "guest_steps": trace_cycles,
            "active_rows": trace_cycles,
            "padded_rows": padded_cycles,
            "n": log_t_u8,
            "log_k_ram": log_k_ram,
            "unaligned_accesses": unaligned_accesses,
            "slow_path_cycles": slow_path_cycles,
            "port_calls": port_calls,
            "outputs_match_native": outputs_match_native,
            "preprocess_ms": preprocess_ms,
            "trace_adapt_ms": trace_adapt_ms,
        }));
    }

    // 3. Witness construction.
    let statement = Statement {
        continuation: None,
        device: traced.device,
    };
    let t_wit = Instant::now();
    let checked = CheckedInputs::of_statement(
        &preprocessing,
        &statement,
        exponent,
        log_k_ram,
        execution.final_pc(),
    )
    .map_err(|e| format!("CheckedInputs::of_statement: {e}"))?;
    let initial_ram = preprocessing.initial_ram(&checked);
    let witness = BinaryJoltWitness::from_facts_with_port_records(
        checked.layout().clone(),
        preprocessing.shared_bytecode().clone(),
        &execution.facts,
        initial_ram,
        &statement.device.memory_layout,
        &execution.ports,
        &execution.straddles,
        execution.precompile_records.take(),
    )
    .map_err(|e| format!("BinaryJoltWitness::from_facts_with_port_records: {e}"))?;
    let witness_ms = t_wit.elapsed().as_secs_f64() * 1e3;
    drop(execution);

    // 4. Prove & verify under release DescriptorPolicy!
    let backend = BinaryJoltBackend::optimized();
    let t_prove = Instant::now();
    let proof_bytes_vec =
        prove(&preprocessing, &statement, &witness, &backend).map_err(|e| format!("prove: {e}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;

    let verifier = preprocessing.verifier();
    let make_admission = || {
        if configuration.m() && !configuration.xbigint() {
            ByteAdmission::Integer
        } else {
            ByteAdmission::Execution
        }
    };

    let t_ver = Instant::now();
    verify(VerifyRequest::bytes(
        verifier,
        &statement,
        &proof_bytes_vec,
        make_admission(),
        Single::default(),
    ))
    .map_err(|e| format!("verify: {e}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;

    let rss_bytes = peak_rss_bytes();
    let proof_bytes = proof_bytes_vec.len();
    let proof_sha256 = sha256_hex(&proof_bytes_vec);

    // 5. Optional 5 CLOB tamper negative controls + honest re-verification.
    let mut negatives_json = Value::Null;
    let mut negatives_all_passed = Value::Null;
    if cli.run_negatives {
        let mut rows_out: Vec<Value> = Vec::new();
        let mut all_ok = true;

        if statement.device.outputs.len() < EXPECTED_OUTPUT_BYTES {
            return Err(format!(
                "cannot run tamper controls on {} output bytes, need {EXPECTED_OUTPUT_BYTES}",
                statement.device.outputs.len()
            ));
        }

        // (1) mutated_state_root
        let mut st_root = statement.clone();
        st_root.device.outputs[0] ^= 1;
        let res = verify(VerifyRequest::bytes(
            verifier,
            &st_root,
            &proof_bytes_vec,
            make_admission(),
            Single::default(),
        ));
        let rejected = res.is_err();
        all_ok &= rejected;
        rows_out.push(json!({
            "control": "mutated_state_root",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (2) mutated_fill_digest
        let mut st_fill = statement.clone();
        st_fill.device.outputs[32] ^= 1;
        let res = verify(VerifyRequest::bytes(
            verifier,
            &st_fill,
            &proof_bytes_vec,
            make_admission(),
            Single::default(),
        ));
        let rejected = res.is_err();
        all_ok &= rejected;
        rows_out.push(json!({
            "control": "mutated_fill_digest",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (3) mutated_order_seq (offset 64 of the batch, which follows the snapshot if there is one)
        let mut st_seq = statement.clone();
        flip_order0_seq(&mut st_seq.device.inputs)?;
        let res = verify(VerifyRequest::bytes(
            verifier,
            &st_seq,
            &proof_bytes_vec,
            make_admission(),
            Single::default(),
        ));
        let rejected = res.is_err();
        all_ok &= rejected;
        rows_out.push(json!({
            "control": "mutated_order_seq",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (4) corrupted_proof_byte
        let mut bad_proof = proof_bytes_vec.clone();
        let mid = bad_proof.len() / 2;
        bad_proof[mid] ^= 1;
        let res = verify(VerifyRequest::bytes(
            verifier,
            &statement,
            &bad_proof,
            make_admission(),
            Single::default(),
        ));
        let rejected = res.is_err();
        all_ok &= rejected;
        rows_out.push(json!({
            "control": "corrupted_proof_byte",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (5) flipped_panic_flag
        let mut st_panic = statement.clone();
        st_panic.device.panic = !st_panic.device.panic;
        let res = verify(VerifyRequest::bytes(
            verifier,
            &st_panic,
            &proof_bytes_vec,
            make_admission(),
            Single::default(),
        ));
        let rejected = res.is_err();
        all_ok &= rejected;
        rows_out.push(json!({
            "control": "flipped_panic_flag",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().map(|e| e.to_string()).unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // Warm inputs only: the guest itself has to refuse a pre-state that does not hash to
        // `prev_state_root`, so these controls run the guest again instead of the verifier.
        for tamper in pre_state_tampers(&statement.device.inputs)? {
            let device = trace_guest(&tamper.raw)
                .map_err(|e| format!("{}: {e}", tamper.control))?
                .device;
            let rejected = GuestRun {
                panicked: device.panic,
                outputs: device.outputs,
            }
            .rejected();
            all_ok &= rejected;
            rows_out.push(json!({
                "control": tamper.control,
                "mutation": tamper.mutation,
                "expected": "rejected",
                "actual": if rejected { "rejected" } else { "ACCEPTED" },
                "rejection_stage": if rejected { "guest_panic" } else { "none" },
            }));
        }

        // (6) honest re-verify
        let honest = verify(VerifyRequest::bytes(
            verifier,
            &statement,
            &proof_bytes_vec,
            make_admission(),
            Single::default(),
        ));
        let accepted = honest.is_ok();
        all_ok &= accepted;
        rows_out.push(json!({
            "control": "honest_original_reverify",
            "expected": "accepted",
            "actual": if accepted { "accepted" } else { "REJECTED" },
            "error": honest.err().map(|e| e.to_string()).unwrap_or_default(),
        }));

        negatives_json = json!(rows_out);
        negatives_all_passed = json!(all_ok);
        if !all_ok {
            return Err(format!("negative controls failed: {negatives_json}"));
        }
    }

    Ok(json!({
        "disclaimer": "NON-ZK RESEARCH PROTOTYPE — synthetic public fixtures only",
        "prover": "binary-jolt",
        "binary_jolt_rev": "dc577ca4",
        "mode": "prove",
        "guest": guest_name,
        "fixture": fixture_name,
        "input_kind": pre_state.input_kind,
        "resting_before": pre_state.resting_before,
        "prev_state_root": pre_state.prev_state_root,
        "state_root": state_root,
        "configuration": configuration.to_string(),
        "decode_mode": "Strict",
        "program_mode": "Public",
        "policy": "release",
        "pcs": "whir-binary",
        "rayon_threads": rayon_threads,
        "host_os": env::consts::OS,
        "host_arch": env::consts::ARCH,
        "elf_len": elf_len,
        "elf_sha256": elf_sha256,
        "guest_steps": trace_cycles,
        "active_rows": trace_cycles,
        "padded_rows": padded_cycles,
        "n": log_t_u8,
        "log_k_ram": log_k_ram,
        "unaligned_accesses": unaligned_accesses,
        "slow_path_cycles": slow_path_cycles,
        "port_calls": port_calls,
        "outputs_match_native": outputs_match_native,
        "preprocess_ms": preprocess_ms,
        "trace_adapt_ms": trace_adapt_ms,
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
    let args: Vec<String> = env::args().skip(1).collect();
    let cli = match parse_cli(&args) {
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

    #[test]
    fn raw_batch_framing_accepts_only_exact_canonical_batches() {
        for orders in [0, 1, 64, 1_024, 2_046] {
            assert_eq!(
                validate_raw_batch_framing(&raw_batch(orders), 65_536),
                Ok(orders)
            );
        }

        let raw = raw_batch(2);
        assert!(validate_raw_batch_framing(&raw[..raw.len() - 1], 65_536).is_err());
        assert!(validate_raw_batch_framing(&raw[..96], 65_536).is_err());
        assert!(validate_raw_batch_framing(&raw[..63], 65_536).is_err());
        assert!(validate_raw_batch_framing(&[], 65_536).is_err());
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(validate_raw_batch_framing(&trailing, 65_536).is_err());

        let mut bad_magic = raw.clone();
        bad_magic[0] ^= 1;
        assert!(validate_raw_batch_framing(&bad_magic, 65_536).is_err());
        let mut huge_count = raw.clone();
        huge_count[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(validate_raw_batch_framing(&huge_count, 65_536).is_err());
        assert_eq!(validate_raw_batch_framing(&raw, 128), Ok(2));
        assert!(validate_raw_batch_framing(&raw, 127).is_err());
    }

    #[test]
    fn order0_seq_mutation_flips_one_bit_and_rejects_an_empty_batch() {
        let raw = raw_batch(1);
        let mut mutated = raw.clone();
        flip_order0_seq(&mut mutated).expect("order 0 present");
        assert_eq!(mutated[64], raw[64] ^ 1);
        mutated[64] ^= 1;
        assert_eq!(mutated, raw);

        let mut empty = raw_batch(0);
        assert!(flip_order0_seq(&mut empty).is_err());
        assert_eq!(empty, raw_batch(0));
    }

    fn cli_error(extra: &[&str]) -> Option<String> {
        let args: Vec<String> = ["--guest", "g", "--fixture", "f"]
            .iter()
            .chain(extra)
            .map(ToString::to_string)
            .collect();
        parse_cli(&args).err()
    }

    #[test]
    fn cli_rejects_trace_only_with_negatives() {
        assert_eq!(cli_error(&[]), None);
        assert_eq!(cli_error(&["--trace-only"]), None);
        assert_eq!(cli_error(&["--run-negatives"]), None);
        assert!(cli_error(&["--trace-only", "--run-negatives"]).is_some());
        assert!(cli_error(&["--run-negatives", "--trace-only"]).is_some());
    }
}
