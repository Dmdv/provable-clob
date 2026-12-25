//! Fresh-process `a16z/jolt@708e6a05` Akita prover, verifier, and CLOB tamper
//! negative-control harness for `provable-clob`.
//!
//! Akita is Jolt's lattice (Module-SIS) polynomial commitment backend over the 128-bit
//! prime field `Prime128Offset6A23801F`. The runner proves the same RV64IMAC guest ELFs as
//! `jolt-runner`, which uses the pairing-based Dory backend, and measures the same stages.
//!
//! Scope note:
//! Akita proofs are transparent, NOT zero-knowledge: upstream rejects `akita` together with
//! `zk` at compile time. Proving runs on the CPU, on 100% synthetic, deterministic, public
//! order-flow fixtures only.

extern crate jolt_inlines_blake3;
extern crate jolt_inlines_keccak256;
extern crate jolt_inlines_sha2;

use bincode::config::standard as wire_config;
use common::jolt_device::{JoltDevice, MemoryConfig, MemoryLayout};
use jolt_akita::{AkitaChunkProfile, AkitaField, AkitaScheduleArtifacts, AkitaScheme};
use jolt_field::Ring;
use jolt_host::{GuestElf, JoltProgramSource, Program};
use jolt_program::execution::TraceInputs;
use jolt_program::preprocess::JoltProgramPreprocessing;
use jolt_prover::akita::preprocessing::{
    preprocess_full, AkitaProverPreprocessing, AkitaVc, AkitaVerifierPreprocessing,
};
use jolt_prover::{JoltBackend, ProverConfig};
use jolt_transcript::{Keccak, ProverState, VerifierState};
use jolt_verifier::proof::{JoltProof, JoltProofClaims};
use jolt_verifier::VerifierError;
use jolt_witness::{JoltVmWitnessConfig, JoltVmWitnessInputs, TraceBackend};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::{self, Display, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Instant;
use tracer::TracerBackend;

const JOLT_REV: &str = "708e6a0519e372065b0f504e31c85fb7fe5b5bba";
const AKITA_REV: &str = "d50f700fb1a292395a717cef0e6f437c7ce2cdb1";

/// Geometry of the packaged dense catalogs (`w8r2`). It describes the auxiliary dense
/// commitments; the one-hot trace commitment uses `ProverConfig::akita_chunk_profile`.
const DENSE_CHUNK_PROFILE: AkitaChunkProfile = AkitaChunkProfile::new(8, 2);

/// Exact native `BatchOutput` length (`clob_core::OUTPUT_BYTES`).
const EXPECTED_OUTPUT_BYTES: usize = 96;
/// Canonical batch framing (`clob_core::{WIRE_MAGIC, HEADER_BYTES, ORDER_BYTES}`).
const BATCH_MAGIC: &[u8] = b"CLOB";
const BATCH_HEADER_BYTES: usize = 64;
const BATCH_ORDER_BYTES: u64 = 32;

const USAGE: &str = "usage: jolt-akita-runner --guest <dir> --fixture <dir> \
[--expected-output <bin>] [--max-trace-length <N>] [--schedule-dir <dir>] [--run-negatives]";

type AkitaProof = JoltProof<AkitaScheme, AkitaVc>;

/// Why a run produced no result row.
#[derive(Debug, PartialEq, Eq)]
enum RunnerError {
    /// The command line is malformed.
    Usage(String),
    /// A guest or fixture file is missing, or does not hold what the runner expects.
    Input(String),
    /// The guest panicked, or its output differs from the native matcher's.
    Parity(String),
    /// An upstream call failed.
    Stage {
        stage: &'static str,
        message: String,
    },
    /// A tampered statement or proof was accepted, or the honest proof was rejected.
    Negatives(String),
}

impl RunnerError {
    /// Adapter for `map_err` on upstream calls.
    fn stage<E: Display>(stage: &'static str) -> impl FnOnce(E) -> Self {
        move |error| Self::Stage {
            stage,
            message: error.to_string(),
        }
    }

    fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Input(_) | Self::Parity(_) | Self::Stage { .. } | Self::Negatives(_) => 1,
        }
    }
}

impl Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "{message}\n{USAGE}"),
            Self::Input(message) | Self::Parity(message) => f.write_str(message),
            Self::Stage { stage, message } => write!(f, "{stage}: {message}"),
            Self::Negatives(rows) => write!(f, "negative controls failed: {rows}"),
        }
    }
}

impl std::error::Error for RunnerError {}

#[derive(Debug, PartialEq, Eq)]
struct Cli {
    guest_dir: PathBuf,
    fixture_dir: PathBuf,
    expected_output: Option<PathBuf>,
    max_trace_length: Option<usize>,
    schedule_dir: Option<PathBuf>,
    run_negatives: bool,
}

fn parse_cli(args: &[String]) -> Result<Cli, RunnerError> {
    let mut guest_dir: Option<PathBuf> = None;
    let mut fixture_dir: Option<PathBuf> = None;
    let mut expected_output: Option<PathBuf> = None;
    let mut max_trace_length: Option<usize> = None;
    let mut schedule_dir: Option<PathBuf> = None;
    let mut run_negatives = false;

    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| RunnerError::Usage(format!("missing value for {flag}")))
        };
        match flag.as_str() {
            "--guest" => guest_dir = Some(PathBuf::from(value()?)),
            "--fixture" => fixture_dir = Some(PathBuf::from(value()?)),
            "--expected-output" => expected_output = Some(PathBuf::from(value()?)),
            "--schedule-dir" => schedule_dir = Some(PathBuf::from(value()?)),
            "--max-trace-length" => {
                let length = value()?.parse::<usize>().map_err(|e| {
                    RunnerError::Usage(format!("invalid value for --max-trace-length: {e}"))
                })?;
                max_trace_length = Some(length);
            }
            "--run-negatives" => run_negatives = true,
            other => return Err(RunnerError::Usage(format!("unknown flag {other}"))),
        }
    }

    Ok(Cli {
        guest_dir: guest_dir.ok_or_else(|| RunnerError::Usage("missing --guest <dir>".into()))?,
        fixture_dir: fixture_dir
            .ok_or_else(|| RunnerError::Usage("missing --fixture <dir>".into()))?,
        expected_output,
        max_trace_length,
        schedule_dir,
        run_negatives,
    })
}

/// Directory of the `.aks` schedule catalogs. The default is the absolute path of the
/// `third_party/jolt` checkout this binary was built from, so it does not depend on the
/// working directory; `--schedule-dir` is for a checkout that has moved since.
fn schedule_directory(cli: &Cli) -> PathBuf {
    cli.schedule_dir
        .clone()
        .unwrap_or_else(AkitaScheduleArtifacts::packaged_directory)
}

fn read_file(path: &Path) -> Result<Vec<u8>, RunnerError> {
    fs::read(path).map_err(|e| RunnerError::Input(format!("read {}: {e}", path.display())))
}

fn dir_name(dir: &Path) -> &str {
    dir.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Process high-water RSS in bytes (exact bytes on macOS; KiB × 1024 on Linux).
fn peak_rss_bytes() -> u64 {
    // SAFETY: `rusage` is a plain C struct of integers, for which all-zero bytes are valid.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `usage` is a live, writable `rusage`, and `getrusage` only writes to it.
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

/// Counts executed guest instructions in a trace, given each row's
/// `virtual_sequence_remaining`. An instruction that Jolt expands into several rows counts
/// once, at the last row of its sequence.
fn count_guest_steps(remaining: impl Iterator<Item = Option<u16>>) -> usize {
    remaining.filter(|r| r.unwrap_or(0) == 0).count()
}

fn read_mem_config(guest_dir: &Path) -> Result<MemoryConfig, RunnerError> {
    let raw = read_file(&guest_dir.join("program.json"))?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|e| RunnerError::Input(format!("parse program.json: {e}")))?;
    let get_u64 = |k: &str| -> Result<u64, RunnerError> {
        v.get("mem_conf")
            .and_then(|mc| mc.get(k))
            .and_then(Value::as_u64)
            .ok_or_else(|| RunnerError::Input(format!("missing mem_conf.{k} in program.json")))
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

fn encode_proof(proof: &AkitaProof) -> Result<Vec<u8>, RunnerError> {
    bincode::serde::encode_to_vec(proof, wire_config()).map_err(RunnerError::stage("encode proof"))
}

/// Decodes a proof and requires it to use every byte of `wire`.
fn decode_proof(wire: &[u8]) -> Result<AkitaProof, String> {
    let (proof, consumed) = bincode::serde::decode_from_slice(wire, wire_config())
        .map_err(|e| format!("decode proof: {e}"))?;
    if consumed != wire.len() {
        return Err(format!(
            "decode proof: {} trailing bytes",
            wire.len() - consumed
        ));
    }
    Ok(proof)
}

fn verify(
    preprocessing: &AkitaVerifierPreprocessing,
    public_io: &JoltDevice,
    proof: &AkitaProof,
) -> Result<(), VerifierError> {
    jolt_verifier::verify::<AkitaField, AkitaScheme, AkitaVc, VerifierState<'_, Keccak>>(
        preprocessing,
        public_io,
        proof,
        None,
    )
}

/// How far a tampered statement or proof got.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Accepted,
    /// The damaged bytes no longer decode as a proof.
    RejectedByDecoder(String),
    RejectedByVerifier {
        variant: String,
        message: String,
    },
}

impl Outcome {
    fn of_verifier(result: Result<(), VerifierError>) -> Self {
        match result {
            Ok(()) => Self::Accepted,
            Err(error) => Self::RejectedByVerifier {
                variant: debug_variant_name(&format!("{error:?}")).to_owned(),
                message: error.to_string(),
            },
        }
    }

    fn accepted(&self) -> bool {
        *self == Self::Accepted
    }

    fn to_row(&self, control: &str, mutation: &str, expect_accept: bool) -> Value {
        let (stage, variant, message) = match self {
            Self::Accepted => ("none", "", ""),
            Self::RejectedByDecoder(message) => ("deserialize", "DecodeError", message.as_str()),
            Self::RejectedByVerifier { variant, message } => {
                ("verifier", variant.as_str(), message.as_str())
            }
        };
        let verdict = |accept: bool| if accept { "accepted" } else { "rejected" };
        json!({
            "control": control,
            "mutation": mutation,
            "expected": verdict(expect_accept),
            "actual": verdict(self.accepted()),
            "rejection_stage": stage,
            "error_variant": variant,
            "error": message.chars().take(180).collect::<String>(),
        })
    }
}

/// Leading identifier of a derived `Debug` rendering, i.e. the enum variant name.
fn debug_variant_name(debug: &str) -> &str {
    let end = debug
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .unwrap_or(debug.len());
    &debug[..end]
}

/// Flips bit 0 of `bytes[offset]`, or reports that the buffer is too short for the control.
fn flip_bit(bytes: &mut [u8], offset: usize, name: &str) -> Result<(), RunnerError> {
    let len = bytes.len();
    let byte = bytes.get_mut(offset).ok_or_else(|| {
        RunnerError::Input(format!(
            "cannot tamper with {name}[{offset}]: only {len} bytes"
        ))
    })?;
    *byte ^= 1;
    Ok(())
}

/// Runs the 5 CLOB tamper controls plus one on a decoded proof claim, then verifies the
/// untouched proof again. Fails unless every tampered case is rejected and the last accepted.
fn run_negative_controls(
    preprocessing: &AkitaVerifierPreprocessing,
    public_io: &JoltDevice,
    proof: &AkitaProof,
    proof_wire: &[u8],
) -> Result<Value, RunnerError> {
    let tampered_io = |mutate: &dyn Fn(&mut JoltDevice) -> Result<(), RunnerError>| {
        let mut io = public_io.clone();
        mutate(&mut io)?;
        Ok::<_, RunnerError>(Outcome::of_verifier(verify(preprocessing, &io, proof)))
    };
    let seq_off = order0_seq_input_offset(&public_io.inputs)
        .ok_or_else(|| RunnerError::Input("input.bin has no order 0 to tamper with".into()))?;

    let wire_off = proof_wire.len() / 2;
    let mut bad_wire = proof_wire.to_vec();
    flip_bit(&mut bad_wire, wire_off, "proof")?;
    let wire_outcome = match decode_proof(&bad_wire) {
        Err(message) => Outcome::RejectedByDecoder(message),
        Ok(bad_proof) => Outcome::of_verifier(verify(preprocessing, public_io, &bad_proof)),
    };

    let mut bad_claim = proof.clone();
    let JoltProofClaims::Clear(claims) = &mut bad_claim.claims else {
        return Err(RunnerError::Negatives(
            "Akita proof does not carry clear claims".into(),
        ));
    };
    claims.stage6b.bytecode_read_raf.fused_inc += AkitaField::from_u64(1);

    let cases = [
        (
            "tamper_output_state_root_bit",
            "outputs[0] ^= 1 (state_root byte 0)".to_owned(),
            tampered_io(&|io| flip_bit(&mut io.outputs, 0, "outputs"))?,
        ),
        (
            "tamper_output_fill_digest_bit",
            "outputs[32] ^= 1 (fill_digest byte 0)".to_owned(),
            tampered_io(&|io| flip_bit(&mut io.outputs, 32, "outputs"))?,
        ),
        (
            "tamper_input_order0_seq",
            format!("inputs[{seq_off}] ^= 1 (order 0 seq byte 0)"),
            tampered_io(&|io| flip_bit(&mut io.inputs, seq_off, "inputs"))?,
        ),
        (
            "tamper_proof_wire_byte",
            format!(
                "proof wire byte {wire_off} of {} ^= 1 (midpoint)",
                proof_wire.len()
            ),
            wire_outcome,
        ),
        (
            "tamper_panicked_flag",
            "panic = true".to_owned(),
            tampered_io(&|io| {
                io.panic = true;
                Ok(())
            })?,
        ),
        (
            "tamper_proof_claim_field",
            "claims.stage6b.bytecode_read_raf.fused_inc += 1".to_owned(),
            Outcome::of_verifier(verify(preprocessing, public_io, &bad_claim)),
        ),
    ];
    let honest = Outcome::of_verifier(verify(preprocessing, public_io, proof));

    let all_ok = cases.iter().all(|(_, _, outcome)| !outcome.accepted()) && honest.accepted();
    let mut rows: Vec<Value> = cases
        .iter()
        .map(|(control, mutation, outcome)| outcome.to_row(control, mutation, false))
        .collect();
    rows.push(honest.to_row("honest_reverify_after_negatives", "none", true));
    let rows = json!(rows);
    if all_ok {
        Ok(rows)
    } else {
        Err(RunnerError::Negatives(rows.to_string()))
    }
}

/// Program preprocessing, prover configuration and the transparent Akita setup.
fn preprocess(
    program: &jolt_program::JoltProgram,
    source: &Program,
    memory_config: &MemoryConfig,
    dimensions: jolt_program::execution::ExecutionDimensions,
    max_padded_trace_length: usize,
    schedule_dir: &Path,
) -> Result<(ProverConfig, AkitaProverPreprocessing), RunnerError> {
    let layout =
        MemoryLayout::try_new(memory_config).map_err(RunnerError::stage("MemoryLayout"))?;
    let program_pre = JoltProgramPreprocessing::new(
        program.expanded_bytecode.clone(),
        program.memory_init.clone(),
        layout,
        program.entry_address,
        max_padded_trace_length,
        source.instruction_profile(),
    )
    .map_err(RunnerError::stage("JoltProgramPreprocessing::new"))?;
    let config = ProverConfig::derive_from_dimensions::<AkitaField>(
        dimensions,
        &program_pre.memory_layout,
        program_pre.ram.min_bytecode_address,
        program_pre.ram.bytecode_words.len(),
        program_pre.max_padded_trace_length,
    )
    .map_err(RunnerError::stage("ProverConfig::derive_from_dimensions"))?;
    let schedules = AkitaScheduleArtifacts::from_directory(schedule_dir, DENSE_CHUNK_PROFILE)
        .map_err(RunnerError::stage("AkitaScheduleArtifacts::from_directory"))?;
    let preprocessing = preprocess_full(&Arc::new(schedules), program_pre, &config)
        .map_err(RunnerError::stage("akita::preprocess_full"))?;
    Ok((config, preprocessing))
}

fn chunk_profile_label(profile: AkitaChunkProfile) -> String {
    format!("{}x{}", profile.chunks, profile.levels)
}

fn run(cli: &Cli) -> Result<Value, RunnerError> {
    let elf_path = cli.guest_dir.join("program.elf");
    let elf = GuestElf::read(elf_path.clone())
        .map_err(|e| RunnerError::Input(format!("read {}: {e}", elf_path.display())))?;
    let elf_len = elf.bytes().len();
    let elf_sha256 = sha256_hex(elf.bytes());

    let inputs = read_file(&cli.fixture_dir.join("input.bin"))?;
    let expected_output = cli.expected_output.as_deref().map(read_file).transpose()?;
    let mem_config = read_mem_config(&cli.guest_dir)?;
    let order_count = validate_postcard_batch_framing(&inputs, mem_config.max_input_size)
        .map_err(|e| RunnerError::Input(format!("input.bin: {e}")))?;

    let guest_name = dir_name(&cli.guest_dir);
    let mut source = Program::new(guest_name);
    source.elf = Some(elf);
    source.set_memory_config(mem_config);

    // 1. Decode the program and trace it once.
    let program = Arc::new(
        source
            .build_jolt_program()
            .map_err(RunnerError::stage("build_jolt_program"))?,
    );
    let program_size = program
        .program_end
        .saturating_sub(common::constants::RAM_START_ADDRESS);
    let mem_config = MemoryConfig {
        program_size: Some(program_size),
        ..mem_config
    };

    let t_trace = Instant::now();
    let trace = program
        .trace_with(
            &mut TracerBackend::new(),
            TraceInputs::new(inputs, Vec::new(), Vec::new(), mem_config),
        )
        .map_err(RunnerError::stage("trace_with"))?;
    let trace_ms = t_trace.elapsed().as_secs_f64() * 1e3;

    let active_rows = trace.dimensions.trace_length;
    let guest_steps = count_guest_steps(
        trace
            .trace
            .proof_rows()
            .iter()
            .map(|row| row.virtual_sequence_remaining()),
    );
    let public_io = trace.device.clone();
    let native_parity = check_native_parity(
        &public_io.outputs,
        expected_output.as_deref(),
        public_io.panic,
    )
    .map_err(RunnerError::Parity)?;

    // 2. One-time preprocessing: program tables and the transparent setup matrices.
    let max_padded_trace_length = cli
        .max_trace_length
        .unwrap_or_else(|| active_rows.next_power_of_two().max(1 << 14));
    let t_pre = Instant::now();
    let (config, prover_pre) = preprocess(
        &program,
        &source,
        &mem_config,
        trace.dimensions,
        max_padded_trace_length,
        &schedule_directory(cli),
    )?;
    let preprocess_ms = t_pre.elapsed().as_secs_f64() * 1e3;

    // 3. Witness assembly.
    let t_wit = Instant::now();
    let program_pre = prover_pre.program_arc().ok_or(RunnerError::Stage {
        stage: "program_arc",
        message: "prover preprocessing is missing the full program".into(),
    })?;
    let n = config.trace_length.ilog2();
    let witness = TraceBackend::try_new(
        JoltVmWitnessConfig::new(n as usize, config.ram_K, config.one_hot_config)
            .include_trusted_advice(false)
            .include_untrusted_advice(false),
        JoltVmWitnessInputs::new(&program, &program_pre, trace),
    )
    .map_err(RunnerError::stage("TraceBackend::try_new"))?;
    let witness_ms = t_wit.elapsed().as_secs_f64() * 1e3;

    // 4. Akita proving on the CPU backend.
    let backend = JoltBackend::<AkitaField, AkitaScheme>::optimized();
    let t_prove = Instant::now();
    let proof = jolt_prover::akita::prove::<AkitaField, AkitaScheme, AkitaVc, ProverState<Keccak>>(
        backend.with_witness(&witness),
        &prover_pre,
        &config,
        None,
        &public_io,
    )
    .map_err(RunnerError::stage("akita::prove"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;

    let proof_wire = encode_proof(&proof)?;

    // 5. Verification.
    let t_ver = Instant::now();
    verify(&prover_pre.verifier, &public_io, &proof)
        .map_err(RunnerError::stage("jolt_verifier::verify"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;
    let rss_bytes = peak_rss_bytes();

    // The published size and digest describe the wire bytes, so those must verify as well.
    let decoded = decode_proof(&proof_wire).map_err(RunnerError::stage("proof round trip"))?;
    verify(&prover_pre.verifier, &public_io, &decoded)
        .map_err(RunnerError::stage("verify decoded proof"))?;

    // 6. Optional tamper controls.
    let negatives = if cli.run_negatives {
        run_negative_controls(&prover_pre.verifier, &public_io, &proof, &proof_wire)?
    } else {
        Value::Null
    };
    let negatives_all_passed = cli.run_negatives.then_some(true);

    Ok(json!({
        "disclaimer": "NON-ZK RESEARCH PROTOTYPE — synthetic public fixtures only",
        "prover": "jolt-akita",
        "jolt_rev": JOLT_REV,
        "akita_rev": AKITA_REV,
        "pcs": "akita-module-sis",
        "field": "Prime128Offset6A23801F",
        "chunk_profile": chunk_profile_label(DENSE_CHUNK_PROFILE),
        "trace_chunk_profile": chunk_profile_label(config.akita_chunk_profile),
        "zk": false,
        "backend": "cpu",
        "program_mode": "full",
        "guest": guest_name,
        "fixture": dir_name(&cli.fixture_dir),
        "order_count": order_count,
        "threads": rayon::current_num_threads(),
        "rayon_threads": env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_string()),
        "host_os": env::consts::OS,
        "host_arch": env::consts::ARCH,
        "elf_len": elf_len,
        "program_size": program_size,
        "elf_sha256": elf_sha256,
        "guest_steps": guest_steps,
        "active_rows": active_rows,
        "padded_trace_length": config.trace_length,
        "padded_rows": config.trace_length,
        "n": n,
        "ram_k": config.ram_K,
        "trace_ms": trace_ms,
        "preprocess_ms": preprocess_ms,
        "witness_ms": witness_ms,
        "prove_ms": prove_ms,
        "verify_ms": verify_ms,
        // Every per-batch stage. `preprocess_ms` is one-time work and stays separate.
        "total_e2e_ms": trace_ms + witness_ms + prove_ms + verify_ms,
        "proof_bytes": proof_wire.len(),
        "proof_sha256": sha256_hex(&proof_wire),
        "peak_rss_bytes": rss_bytes,
        "native_parity": native_parity,
        "outputs_match_native": native_parity,
        "verified": true,
        "negatives_all_passed": negatives_all_passed,
        "negatives": negatives,
    }))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_cli(&args).and_then(|cli| run(&cli)) {
        Ok(row) => println!("{row}"),
        Err(error) => {
            eprintln!("FAILED: {error}");
            process::exit(error.exit_code());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Result<Cli, RunnerError> {
        parse_cli(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    fn usage_error(args: &[&str]) -> String {
        match cli(args) {
            Err(error @ RunnerError::Usage(_)) => {
                assert_eq!(error.exit_code(), 2);
                error.to_string()
            }
            other => panic!("{args:?}: expected a usage error, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_required_and_optional_flags() {
        let minimal = cli(&["--guest", "g", "--fixture", "f"]).expect("minimal");
        assert_eq!(
            minimal,
            Cli {
                guest_dir: "g".into(),
                fixture_dir: "f".into(),
                expected_output: None,
                max_trace_length: None,
                schedule_dir: None,
                run_negatives: false,
            }
        );

        let full = cli(&[
            "--run-negatives",
            "--max-trace-length",
            "262144",
            "--schedule-dir",
            "s",
            "--expected-output",
            "e.bin",
            "--fixture",
            "f",
            "--guest",
            "g",
        ])
        .expect("full");
        assert_eq!(full.expected_output, Some("e.bin".into()));
        assert_eq!(full.max_trace_length, Some(262_144));
        assert_eq!(full.schedule_dir, Some("s".into()));
        assert!(full.run_negatives);
    }

    #[test]
    fn cli_rejects_missing_unknown_and_malformed_arguments() {
        assert!(usage_error(&[]).contains("missing --guest"));
        assert!(usage_error(&["--guest", "g"]).contains("missing --fixture"));
        assert!(usage_error(&["--guest", "g", "--fixture"]).contains("missing value for --fixture"));
        assert!(
            usage_error(&["--guest", "g", "--fixture", "f", "--pcs", "akita"])
                .contains("unknown flag --pcs")
        );
        for value in ["", "-1", "2^18"] {
            assert!(
                usage_error(&[
                    "--guest",
                    "g",
                    "--fixture",
                    "f",
                    "--max-trace-length",
                    value
                ])
                .contains("invalid value for --max-trace-length"),
                "{value:?}"
            );
        }
    }

    #[test]
    fn default_schedule_directory_is_absolute_and_loads() {
        let mut args = cli(&["--guest", "g", "--fixture", "f"]).expect("cli");
        let default = schedule_directory(&args);
        assert!(default.is_absolute());
        let schedules = AkitaScheduleArtifacts::from_directory(&default, DENSE_CHUNK_PROFILE)
            .expect("packaged catalogs load");
        assert_eq!(schedules.dense_profile(), DENSE_CHUNK_PROFILE);

        args.schedule_dir = Some("elsewhere".into());
        assert_eq!(schedule_directory(&args), PathBuf::from("elsewhere"));
        assert!(AkitaScheduleArtifacts::from_directory(
            schedule_directory(&args),
            DENSE_CHUNK_PROFILE
        )
        .is_err());
    }

    #[test]
    fn guest_steps_count_each_expanded_instruction_once() {
        assert_eq!(count_guest_steps([].into_iter()), 0);
        // Two plain rows, one 3-row expansion, one 1-row expansion.
        let rows = [None, Some(2), Some(1), Some(0), Some(0), None];
        assert_eq!(count_guest_steps(rows.into_iter()), 4);
    }

    #[test]
    fn rejection_rows_name_the_stage_and_error_variant() {
        let mismatch = Outcome::of_verifier(Err(VerifierError::ProtocolAxisUnimplemented {
            axis: "a",
            pending: "b",
        }));
        assert!(!mismatch.accepted());
        let row = mismatch.to_row("c", "m", false);
        assert_eq!(row["actual"], "rejected");
        assert_eq!(row["rejection_stage"], "verifier");
        assert_eq!(row["error_variant"], "ProtocolAxisUnimplemented");

        let undecodable = Outcome::RejectedByDecoder("bad".into()).to_row("c", "m", false);
        assert_eq!(undecodable["rejection_stage"], "deserialize");

        let accepted = Outcome::of_verifier(Ok(())).to_row("c", "m", false);
        assert_eq!(accepted["expected"], "rejected");
        assert_eq!(accepted["actual"], "accepted");
        assert_eq!(accepted["rejection_stage"], "none");

        assert_eq!(debug_variant_name("Unit"), "Unit");
        assert_eq!(debug_variant_name("Tuple(3)"), "Tuple");
        assert_eq!(debug_variant_name("Named { a: 1 }"), "Named");
    }

    #[test]
    fn output_controls_flip_one_bit_and_reject_short_buffers() {
        // Offsets of the state_root and fill_digest controls inside the 96-byte output.
        for offset in [0, 32] {
            let mut out = sample_output();
            flip_bit(&mut out, offset, "outputs").expect("inside the output");
            let changed: Vec<usize> = (0..out.len())
                .filter(|&i| out[i] != sample_output()[i])
                .collect();
            assert_eq!(changed, [offset]);
            assert_eq!(out[offset] ^ sample_output()[offset], 1);
        }
        assert!(flip_bit(&mut [0; 33], 32, "outputs").is_ok());
        let short = flip_bit(&mut [0; 32], 32, "outputs");
        assert!(matches!(short, Err(RunnerError::Input(m)) if m.contains("outputs[32]")));
        assert!(flip_bit(&mut [], 0, "outputs").is_err());
    }

    #[test]
    fn undecodable_proof_bytes_are_an_error() {
        assert!(decode_proof(&[]).is_err());
        assert!(decode_proof(&[0xff; 64]).is_err());
    }

    #[test]
    fn skipped_native_parity_reports_null_not_true() {
        let skipped = check_native_parity(&[0xaa, 0xbb], None, false).expect("unchecked ok");
        assert_eq!(skipped, None);
        assert_eq!(
            json!({ "native_parity": skipped })["native_parity"],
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
        assert_eq!(check_native_parity(&exp, Some(&exp), false), Ok(Some(true)));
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
        let mut huge_count = raw.clone();
        huge_count[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(validate_postcard_batch_framing(&postcard(&huge_count), 65_536).is_err());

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
