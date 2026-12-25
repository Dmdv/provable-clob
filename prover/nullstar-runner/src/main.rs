#![recursion_limit = "256"]

//! Fresh-process `LayerZero-Labs/nullstar@dc9b4942` prover, verifier, trace profiler,
//! and tamper negative-control harness for `provable-clob`.
//!
//! Scope note:
//! `LayerZero-Labs/nullstar` is an experimental, unaudited research prototype and is NOT zero-knowledge.
//! Inputs, advice, and memory contents are NOT hidden. Use 100% synthetic, deterministic,
//! public order-flow fixtures only.

use magnetar::pcs::flock::DefaultFlock;
use magnetar::pcs::hash::{DefaultHash, PerRoleHash};
use magnetar::pcs::{Akita, KeyEnv, Pcs, Precommitment};
use magnetar::subprotocols::bitz::Profile;
use magnetar::subprotocols::mtable::NO_TABLE;
use magnetar::zkvm::jolt_eei::image::Image;
use magnetar::zkvm::jolt_eei::layout::Layout;
use magnetar::zkvm::jolt_eei::{Fixture, Program};
use magnetar::zkvm::prover::advice::{d_u_byte, AdvicePublic};
use magnetar::zkvm::prover::assemble::{Preprocessed, TrustedCommitment};
use magnetar::zkvm::prover::e2e;
use magnetar::zkvm::prover::honest::{self, RunOptions};
use magnetar::zkvm::prover::keccak_shout;
use magnetar::zkvm::prover::keygen::{program_key, program_record_with, KeygenOptions};
use magnetar::zkvm::prover::modules::Module;
use magnetar::zkvm::prover::params::{Backend, ProgramMode};
use magnetar::zkvm::prover::ram::RamPublic;
use magnetar::zkvm::prover::templates::{TemplateProvider, STANDARD_PROVIDERS};
use magnetar::zkvm::prover::types::PublicJ;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: magnetar::runtime::pool::RoomAllocator = magnetar::runtime::pool::RoomAllocator;

const MUL_MOP_MASK: u16 = 0x001F;
const DIV_REM_MOP_MASK: u16 = 0x1FE0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PcsKind {
    WhirQuarter,
    WhirPerRole,
    Flock,
    Akita,
}

impl PcsKind {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "whir" | "whir-quarter" => Ok(Self::WhirQuarter),
            "whir-per-role" => Ok(Self::WhirPerRole),
            "flock" => Ok(Self::Flock),
            "akita" => Ok(Self::Akita),
            other => Err(format!(
                "unknown --pcs {other}; expected whir-quarter, whir-per-role, flock, or akita"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::WhirQuarter => "whir-quarter",
            Self::WhirPerRole => "whir-per-role",
            Self::Flock => "flock",
            Self::Akita => "akita",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestedMode {
    Auto,
    Full,
    Committed,
}

impl RequestedMode {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "full" => Ok(Self::Full),
            "committed" => Ok(Self::Committed),
            other => Err(format!(
                "unknown --mode {other}; expected auto, full, or committed"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeccakModuleArg {
    None,
    CheckedStores,
    Shout,
    GkrCheckedStores,
    GkrShout,
}

impl KeccakModuleArg {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "checked-stores" => Ok(Self::CheckedStores),
            "shout" => Ok(Self::Shout),
            "gkr-checked-stores" => Ok(Self::GkrCheckedStores),
            "gkr-shout" => Ok(Self::GkrShout),
            other => Err(format!(
                "unknown --keccak-module {other}; expected none, checked-stores, shout, gkr-checked-stores, or gkr-shout"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::CheckedStores => "checked-stores",
            Self::Shout => "shout",
            Self::GkrCheckedStores => "gkr-checked-stores",
            Self::GkrShout => "gkr-shout",
        }
    }

    fn to_module(self) -> Option<Module> {
        match self {
            Self::None => None,
            Self::CheckedStores => Some(Module::KeccakCheckedStore),
            Self::Shout => Some(Module::KeccakShout),
            Self::GkrCheckedStores => Some(Module::KeccakGkrCheckedStore),
            Self::GkrShout => Some(Module::KeccakGkrShout),
        }
    }
}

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
    scratch_dir: PathBuf,
    pcs: PcsKind,
    mode: RequestedMode,
    keccak_module: KeccakModuleArg,
    trace_only: bool,
    check_public_refusal: bool,
    run_negatives: bool,
}

fn parse_cli(args: &[String]) -> Result<Cli, String> {
    let mut guest_dir: Option<PathBuf> = None;
    let mut fixture_dir: Option<PathBuf> = None;
    let mut expected_output: Option<PathBuf> = None;
    let mut scratch_dir: Option<PathBuf> = None;
    let mut pcs = PcsKind::WhirQuarter;
    let mut mode = RequestedMode::Auto;
    let mut keccak_module = KeccakModuleArg::None;
    let mut trace_only = false;
    let mut check_public_refusal = false;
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
            "--scratch" => {
                i += 1;
                scratch_dir = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --scratch")?,
                ));
            }
            "--pcs" => {
                i += 1;
                pcs = PcsKind::parse(args.get(i).ok_or("missing value for --pcs")?)?;
            }
            "--mode" => {
                i += 1;
                mode = RequestedMode::parse(args.get(i).ok_or("missing value for --mode")?)?;
            }
            "--keccak-module" => {
                i += 1;
                keccak_module = KeccakModuleArg::parse(
                    args.get(i).ok_or("missing value for --keccak-module")?,
                )?;
            }
            "--trace-only" => trace_only = true,
            "--check-public-refusal" => check_public_refusal = true,
            "--run-negatives" => run_negatives = true,
            other => return Err(format!("unknown flag {other}")),
        }
        i += 1;
    }

    if trace_only && (run_negatives || check_public_refusal) {
        return Err(
            "--run-negatives and --check-public-refusal need a proof and cannot be combined with --trace-only"
                .into(),
        );
    }

    let guest_dir = guest_dir.ok_or("missing --guest <dir>")?;
    let fixture_dir = fixture_dir.ok_or("missing --fixture <dir>")?;
    let scratch_dir = scratch_dir.unwrap_or_else(|| {
        env::temp_dir().join(format!("provable-clob-scratch-{}", process::id()))
    });

    Ok(Cli {
        guest_dir,
        fixture_dir,
        expected_output,
        scratch_dir,
        pcs,
        mode,
        keccak_module,
        trace_only,
        check_public_refusal,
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

/// Process high-water RSS in bytes (exact bytes on macOS; KiB × 1024 on Linux).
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

/// A requested Keccak module that proves nothing means the wrong guest was selected.
fn check_keccak_calls(module: KeccakModuleArg, calls: Option<usize>) -> Result<(), String> {
    if module != KeccakModuleArg::None && calls == Some(0) {
        return Err(
            "keccak module requested, but guest executed 0 Keccak advice calls (use clob_slab_keccak_advice)"
                .into(),
        );
    }
    Ok(())
}

struct TracerRun {
    halted: bool,
    steps: u64,
    panicked: bool,
    outputs: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
struct TracerParity {
    tracer_steps: Option<u64>,
    outputs_match_tracer: Option<bool>,
    steps_match_tracer: Option<bool>,
}

fn check_tracer_parity(
    tracer: Option<&TracerRun>,
    guest_steps: u64,
    facts_outputs: &[u8],
    facts_panic: bool,
) -> Result<TracerParity, String> {
    let Some(tr) = tracer else {
        return Ok(TracerParity {
            tracer_steps: None,
            outputs_match_tracer: None,
            steps_match_tracer: None,
        });
    };
    let mut padded_tracer_out = tr.outputs.clone();
    padded_tracer_out.resize(facts_outputs.len().max(padded_tracer_out.len()), 0);
    let outputs_match = facts_outputs == padded_tracer_out && facts_panic == tr.panicked;
    let steps_match = guest_steps == tr.steps;
    if !tr.halted || !outputs_match {
        return Err(format!(
            "tracer parity failure: halted={} panic={facts_panic} outputs_match_tracer={outputs_match} steps=({guest_steps},{})",
            tr.halted, tr.steps
        ));
    }
    Ok(TracerParity {
        tracer_steps: Some(tr.steps),
        outputs_match_tracer: Some(outputs_match),
        steps_match_tracer: Some(steps_match),
    })
}

fn check_native_parity(
    actual_outputs: &[u8],
    expected_output: Option<&[u8]>,
    panicked: bool,
) -> Result<Option<bool>, String> {
    if panicked {
        return Err("guest panicked during execution".into());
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

/// Exact `mul` and `div_rem` executed instruction counts from `honest::run` (works for both full and committed ELFs).
fn count_m_instructions(
    elf: &[u8],
    config: magnetar::zkvm::jolt_eei::layout::MemConfig,
    fixture: &Fixture,
    backend: Backend,
    env: &KeyEnv,
) -> Result<(u64, u64, u64, u64, Vec<String>), String> {
    let record_full = program_record_with(
        elf,
        config,
        &KeygenOptions {
            mode: Some(ProgramMode::Full),
            n_max: None,
            mldsa: None,
        },
    )
    .map_err(|e| format!("record: {e}"))?;
    let (record, key, table) = match program_key(&record_full, STANDARD_PROVIDERS) {
        Ok((k, t)) => (record_full, k, t),
        Err(_) => {
            let record_comm = program_record_with(
                elf,
                config,
                &KeygenOptions {
                    mode: Some(ProgramMode::Committed),
                    n_max: None,
                    mldsa: None,
                },
            )
            .map_err(|e| format!("record(committed): {e}"))?;
            let (k, t, _) = magnetar::zkvm::prover::keygen::program_key_committed::<DefaultHash>(
                &record_comm,
                STANDARD_PROVIDERS,
                env,
            )
            .map_err(|e| format!("key(committed): {e}"))?;
            (record_comm, k, t)
        }
    };
    let run = honest::run(
        &record,
        &key,
        &table,
        fixture,
        RunOptions {
            bitz: Profile::SHIPPED,
            backend,
        },
    )
    .map_err(|e| format!("honest::run: {e}"))?;
    let cycles = &run.honest.run.cycles[..=run.honest.run.halt_cycle];
    let mut mul = 0u64;
    let mut div_rem = 0u64;
    let mut sample_m_pcs: Vec<String> = Vec::new();
    for c in cycles {
        if c.mop != 0 {
            if (c.mop & MUL_MOP_MASK) != 0 {
                mul += 1;
            }
            if (c.mop & DIV_REM_MOP_MASK) != 0 {
                div_rem += 1;
            }
            if sample_m_pcs.len() < 8 {
                let op_name = magnetar::zkvm::rom::MOp::from_mop(c.mop)
                    .map(|m| m.name())
                    .unwrap_or("?");
                sample_m_pcs.push(format!("{op_name}@pc_f={:#x}", c.pc_f));
            }
        }
    }
    Ok((
        mul,
        div_rem,
        run.honest.run.steps,
        (run.honest.run.halt_cycle + 1) as u64,
        sample_m_pcs,
    ))
}

fn verify_tampered_statement<B: Pcs>(
    vk: &B::VerifierKey,
    parts: &magnetar::zkvm::prover::inputs::ProverInputs,
    tampered_stmt: &magnetar::zkvm::statement::JoltStatement,
    c_t: Option<&[u8]>,
    narg: &[u8],
) -> Result<(), String> {
    let layout = Layout::new(&parts.key.config).map_err(|e| e.to_string())?;
    let ram = RamPublic::new(
        &layout,
        (parts.key.text_start, parts.key.text_end),
        parts.params.l_ram,
        tampered_stmt,
    )
    .map_err(|e| e.to_string())?;
    let advice = AdvicePublic::new(
        &parts.key.config,
        parts.params.l_ram,
        d_u_byte(tampered_stmt.d_u),
        tampered_stmt.trusted_advice.is_some(),
    )
    .map_err(|e| e.to_string())?;
    let base_pub = parts.public();
    let tampered_pub = PublicJ {
        statement: tampered_stmt,
        ram: &ram,
        advice: &advice,
        ..base_pub
    };
    e2e::verify_unadmitted::<B>(vk, &tampered_pub, c_t, narg).map_err(|e| e.to_string())
}

fn run_with_backend<B: Pcs>(cli: &Cli) -> Result<Value, String> {
    fs::create_dir_all(&cli.scratch_dir).map_err(|e| format!("mkdir scratch: {e}"))?;
    let env = KeyEnv {
        scratch: &cli.scratch_dir,
    };

    let elf_path = cli.guest_dir.join("program.elf");
    let elf = fs::read(&elf_path).map_err(|e| format!("read {}: {e}", elf_path.display()))?;
    let elf_len = elf.len();
    let elf_sha256 = sha256_hex(&elf);
    let image = Image::parse(&elf).map_err(|e| format!("Image::parse: {e}"))?;
    let image_size = image.program_size();

    let program = Program::read(&cli.guest_dir).map_err(|e| format!("Program::read: {e}"))?;
    let mut fixture = Fixture::read(&cli.fixture_dir).map_err(|e| format!("Fixture::read: {e}"))?;
    validate_postcard_batch_framing(&fixture.input, program.config.max_input_size)
        .map_err(|e| format!("input.bin: {e}"))?;
    let expected_output = match &cli.expected_output {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?),
        None => None,
    };

    // 1. Native discovery / Jolt reference tracer parity check.
    let mut keccak_discovery_ms = 0.0f64;
    let mut keccak_calls: Option<usize> = None;
    let keccak_provider = if let Some(module) = cli.keccak_module.to_module() {
        let t_disc = Instant::now();
        let (provider, calls) =
            keccak_shout::prepare_profile(module, &elf, &program.config, &mut fixture, 0, 1 << 30)?;
        keccak_discovery_ms = t_disc.elapsed().as_secs_f64() * 1e3;
        keccak_calls = Some(calls);
        Some(provider)
    } else {
        None
    };

    check_keccak_calls(cli.keccak_module, keccak_calls)?;

    let tracer_run = if keccak_provider.is_some() {
        None
    } else {
        let mut tracer_machine = program
            .reference(&fixture)
            .map_err(|e| format!("Program::reference: {e}"))?;
        let tracer_end = tracer_machine.run(1 << 36);
        Some(TracerRun {
            halted: tracer_end == Ok(true),
            steps: tracer_machine.steps,
            panicked: tracer_machine.panicked(),
            outputs: tracer_machine.outputs().to_vec(),
        })
    };

    // 2. Preprocessing & witness assembly.
    let t_pre = Instant::now();
    let want_committed = match cli.mode {
        RequestedMode::Full => false,
        RequestedMode::Committed => true,
        RequestedMode::Auto => image_size > 65_536,
    };

    let providers_vec: Vec<&dyn TemplateProvider> = match &keccak_provider {
        Some(p) => p.providers().to_vec(),
        None => STANDARD_PROVIDERS.to_vec(),
    };

    let build_preprocessed = |committed: bool| -> Result<Preprocessed<B>, String> {
        if committed {
            Preprocessed::<B>::committed(&elf, program.config, &providers_vec, &env)
        } else {
            Preprocessed::<B>::full(&elf, program.config, &providers_vec)
        }
    };

    let (preprocessed, actual_mode) = match build_preprocessed(want_committed) {
        Ok(p) => (p, if want_committed { "committed" } else { "full" }),
        Err(e) if cli.mode == RequestedMode::Auto && e.contains("Π7") => {
            (build_preprocessed(true)?, "committed")
        }
        Err(e) => {
            return Err(format!(
                "preprocess ({}): {e}",
                if want_committed { "committed" } else { "full" }
            ))
        }
    };
    let program_key_ms = t_pre.elapsed().as_secs_f64() * 1e3;

    let t_wit = Instant::now();
    let mut precommitments: Vec<Precommitment<B>> = Vec::new();
    let mut trusted_encoding: Option<Vec<u8>> = None;
    let mut trusted_precommit_ms = 0.0f64;

    let (mut parts, facts, c_p) = if fixture.trusted_advice.is_empty() {
        preprocessed.parts(&fixture)?
    } else {
        let t_ct = Instant::now();
        let commitment =
            TrustedCommitment::<B>::new(&program.config, &fixture.trusted_advice, &env)?;
        let ct_pre = commitment.pre(&env)?;
        trusted_precommit_ms = t_ct.elapsed().as_secs_f64() * 1e3;
        trusted_encoding = Some(commitment.encoding.clone());
        let (parts, facts, cp) = preprocessed.parts_trusted(&fixture, &commitment)?;
        // Note: precommitments must be in layout order: C_P first (if committed), then C_T.
        if let Some(cp) = cp {
            precommitments.push(cp.precommitment);
            precommitments.push(ct_pre);
            (parts, facts, None)
        } else {
            precommitments.push(ct_pre);
            (parts, facts, None)
        }
    };
    if let Some(cp) = c_p {
        precommitments.push(cp.precommitment);
    }
    let witness_ms = t_wit.elapsed().as_secs_f64() * 1e3;

    let w_f = parts.table.w_f;
    let table_ops = parts.table.ops;
    let n = facts.n;
    let l_ram = facts.l_ram;
    let ell = if facts.l == NO_TABLE { 0 } else { facts.l };
    let lp = if facts.lp == NO_TABLE { 0 } else { facts.lp };
    let guest_steps = facts.steps;
    let active_rows = (facts.halt_cycle + 1) as u64;
    let padded_rows = 1u64 << n;

    let tracer_parity = check_tracer_parity(
        tracer_run.as_ref(),
        guest_steps,
        &facts.outputs,
        facts.panic,
    )?;
    let keccak_padded_calls: Option<usize> = parts
        .public()
        .modules
        .first()
        .map(|t| 1usize << t.log_entries);
    let outputs_match_native =
        check_native_parity(&facts.outputs, expected_output.as_deref(), facts.panic)?;

    let rayon_threads = env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "default".to_string());

    if cli.trace_only {
        let (mul, div_rem, sample_m_pcs) = if ell == 0 {
            (0u64, 0u64, Vec::new())
        } else {
            let (m, d, _, _, pcs) =
                count_m_instructions(&elf, program.config, &fixture, Backend::of(B::ID), &env)?;
            (m, d, pcs)
        };
        return Ok(json!({
            "disclaimer": "NON-ZK RESEARCH PROTOTYPE — synthetic public fixtures only",
            "mode": "trace_only",
            "guest": cli.guest_dir.file_name().and_then(|s| s.to_str()).unwrap_or("unknown"),
            "fixture": cli.fixture_dir.file_name().and_then(|s| s.to_str()).unwrap_or("unknown"),
            "pcs": cli.pcs.as_str(),
            "program_mode": actual_mode,
            "has_trusted_advice": trusted_encoding.is_some(),
            "rayon_threads": rayon_threads,
            "host_os": env::consts::OS,
            "host_arch": env::consts::ARCH,
            "elf_len": elf_len,
            "image_size": image_size,
            "w_f": w_f,
            "j_g": parts.table.j_g,
            "r_pool": parts.table.r_pool,
            "elf_sha256": elf_sha256,
            "table_ops_hex": format!("{table_ops:#06x}"),
            "guest_steps": guest_steps,
            "tracer_steps": tracer_parity.tracer_steps,
            "steps_match_tracer": tracer_parity.steps_match_tracer,
            "outputs_match_tracer": tracer_parity.outputs_match_tracer,
            "outputs_match_native": outputs_match_native,
            "active_rows": active_rows,
            "padded_rows": padded_rows,
            "n": n,
            "L": l_ram,
            "ell": ell,
            "lp": lp,
            "mul": mul,
            "div_rem": div_rem,
            "sample_m_pcs": sample_m_pcs,
            "program_key_ms": program_key_ms,
            "witness_ms": witness_ms,
            "keccak_module": cli.keccak_module.as_str(),
            "keccak_discovery_ms": keccak_discovery_ms,
            "keccak_calls": keccak_calls,
            "keccak_padded_calls": keccak_padded_calls,
            "peak_rss_bytes": peak_rss_bytes(),
        }));
    }

    // 3. PCS keys, prove, verify_unadmitted.
    let t_keys = Instant::now();
    let params = B::params(&parts.slots.pcs).map_err(|e| format!("B::params: {e}"))?;
    let pk = B::prover_key(&params, &env).map_err(|e| format!("B::prover_key: {e}"))?;
    let prover_key_ms = t_keys.elapsed().as_secs_f64() * 1e3;
    let vk = B::verifier_key(&params, &env).map_err(|e| format!("B::verifier_key: {e}"))?;
    let keys_ms = t_keys.elapsed().as_secs_f64() * 1e3;

    let g = if cli.run_negatives {
        parts.slots_w.words.clone()
    } else {
        parts.take_g()
    };
    let (public, witness) = (parts.public(), parts.witness());

    let t_prove = Instant::now();
    let (narg, sizes) = e2e::prove::<B>(&pk, &public, &witness, g, precommitments)
        .map_err(|e| format!("e2e::prove: {e}"))?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1e3;
    let keccak_proof_bytes = sizes.keccak_lane;

    let t_ver = Instant::now();
    e2e::verify_unadmitted::<B>(&vk, &public, trusted_encoding.as_deref(), &narg)
        .map_err(|e| format!("e2e::verify_unadmitted: {e}"))?;
    let verify_ms = t_ver.elapsed().as_secs_f64() * 1e3;

    // Capture peak RSS right after honest prove+verify, before optional M-counting or negatives.
    let rss_bytes = peak_rss_bytes();
    let proof_bytes = narg.len();
    let proof_sha256 = sha256_hex(&narg);

    // 4. Optional public `e2e::verify` refusal check (`kind 1 is not admitted`).
    let mut public_verify_refused = Value::Null;
    let mut public_verify_error = Value::Null;
    if cli.check_public_refusal {
        match e2e::verify::<B>(&vk, &public, trusted_encoding.as_deref(), &narg) {
            Ok(()) => {
                return Err("UNEXPECTED: public e2e::verify accepted unadmitted kind 1".into());
            }
            Err(e) => {
                let msg = e.to_string();
                let expected = msg.contains("kind 1 is not admitted");
                public_verify_refused = json!(expected);
                public_verify_error = json!(msg);
                if !expected {
                    return Err(format!(
                        "public e2e::verify failed with unexpected error: {msg}"
                    ));
                }
            }
        }
    }

    // 5. Optional 5 CLOB-specific tamper negative controls + honest re-verification.
    let mut negatives_json = Value::Null;
    let mut negatives_all_passed = Value::Null;
    if cli.run_negatives {
        let mut rows: Vec<Value> = Vec::new();
        let mut all_ok = true;

        if parts.statement.outputs.len() < EXPECTED_OUTPUT_BYTES {
            return Err(format!(
                "cannot run tamper controls on {} output bytes, need {EXPECTED_OUTPUT_BYTES}",
                parts.statement.outputs.len()
            ));
        }

        // (1) mutated_state_root: flip bit 0 of state_root (outputs[0]) with consistent RamPublic
        let mut st_root = parts.statement.clone();
        st_root.outputs[0] ^= 1;
        let res = verify_tampered_statement::<B>(
            &vk,
            &parts,
            &st_root,
            trusted_encoding.as_deref(),
            &narg,
        );
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "mutated_state_root",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (2) mutated_fill_digest: flip bit 0 of fill_digest (outputs[32]) with consistent RamPublic
        let mut st_fill = parts.statement.clone();
        st_fill.outputs[32] ^= 1;
        let res = verify_tampered_statement::<B>(
            &vk,
            &parts,
            &st_fill,
            trusted_encoding.as_deref(),
            &narg,
        );
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "mutated_fill_digest",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (3) mutated_order_seq: flip bit 0 of order 0's seq byte inside public inputs
        let mut st_seq = parts.statement.clone();
        let seq_off = order0_seq_input_offset(&st_seq.inputs)
            .ok_or("input.bin too short to locate order 0 seq offset")?;
        st_seq.inputs[seq_off] ^= 1;
        let res = verify_tampered_statement::<B>(
            &vk,
            &parts,
            &st_seq,
            trusted_encoding.as_deref(),
            &narg,
        );
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "mutated_order_seq",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "input_byte_offset": seq_off,
            "error": res.err().unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (4) corrupted_proof_byte: flip bit 0 in middle of NARG proof
        let mut bad_narg = narg.clone();
        let mid = bad_narg.len() / 2;
        bad_narg[mid] ^= 1;
        let res = e2e::verify_unadmitted::<B>(&vk, &public, trusted_encoding.as_deref(), &bad_narg)
            .map_err(|e| e.to_string());
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "corrupted_proof_byte",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "proof_byte_offset": mid,
            "error": res.err().unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (5) flipped_panic_flag: toggle panic flag with consistent RamPublic
        let mut st_panic = parts.statement.clone();
        st_panic.panic = !st_panic.panic;
        let res = verify_tampered_statement::<B>(
            &vk,
            &parts,
            &st_panic,
            trusted_encoding.as_deref(),
            &narg,
        );
        let rejected = res.is_err();
        all_ok &= rejected;
        rows.push(json!({
            "control": "flipped_panic_flag",
            "expected": "rejected",
            "actual": if rejected { "rejected" } else { "ACCEPTED" },
            "error": res.err().unwrap_or_default().chars().take(180).collect::<String>(),
        }));

        // (6) Optional trusted-advice C_T tamper check when trusted advice is active
        if let Some(ct_bytes) = &trusted_encoding {
            let mut bad_ct = ct_bytes.clone();
            let mid_ct = bad_ct.len() / 2;
            bad_ct[mid_ct] ^= 1;
            let res = e2e::verify_unadmitted::<B>(&vk, &public, Some(&bad_ct), &narg)
                .map_err(|e| e.to_string());
            let rejected = res.is_err();
            all_ok &= rejected;
            rows.push(json!({
                "control": "corrupted_trusted_advice_ct",
                "expected": "rejected",
                "actual": if rejected { "rejected" } else { "ACCEPTED" },
                "error": res.err().unwrap_or_default().chars().take(180).collect::<String>(),
            }));
        }

        // (7) Honest original re-verification
        let honest_again =
            e2e::verify_unadmitted::<B>(&vk, &public, trusted_encoding.as_deref(), &narg)
                .map_err(|e| e.to_string());
        let accepted = honest_again.is_ok();
        all_ok &= accepted;
        rows.push(json!({
            "control": "honest_original_reverify",
            "expected": "accepted",
            "actual": if accepted { "accepted" } else { "REJECTED" },
            "error": honest_again.err().unwrap_or_default(),
        }));

        negatives_json = json!(rows);
        negatives_all_passed = json!(all_ok);
        if !all_ok {
            return Err(format!("negative controls failed: {negatives_json}"));
        }
    }

    // 6. Exact executed M-extension counts (0 cost when ell == 0).
    let (mul, div_rem) = if ell == 0 {
        (0u64, 0u64)
    } else {
        let (m, d, _, _, _) =
            count_m_instructions(&elf, program.config, &fixture, Backend::of(B::ID), &env)?;
        (m, d)
    };

    Ok(json!({
        "disclaimer": "NON-ZK RESEARCH PROTOTYPE — synthetic public fixtures only",
        "mode": "prove",
        "guest": cli.guest_dir.file_name().and_then(|s| s.to_str()).unwrap_or("unknown"),
        "fixture": cli.fixture_dir.file_name().and_then(|s| s.to_str()).unwrap_or("unknown"),
        "pcs": cli.pcs.as_str(),
        "program_mode": actual_mode,
        "keccak_module": cli.keccak_module.as_str(),
        "keccak_discovery_ms": keccak_discovery_ms,
        "keccak_calls": keccak_calls,
        "keccak_padded_calls": keccak_padded_calls,
        "keccak_proof_bytes": keccak_proof_bytes,
        "has_trusted_advice": trusted_encoding.is_some(),
        "rayon_threads": rayon_threads,
        "host_os": env::consts::OS,
        "host_arch": env::consts::ARCH,
        "elf_len": elf_len,
        "image_size": image_size,
        "w_f": w_f,
        "elf_sha256": elf_sha256,
        "table_ops_hex": format!("{table_ops:#06x}"),
        "guest_steps": guest_steps,
        "tracer_steps": tracer_parity.tracer_steps,
        "steps_match_tracer": tracer_parity.steps_match_tracer,
        "outputs_match_tracer": tracer_parity.outputs_match_tracer,
        "outputs_match_native": outputs_match_native,
        "active_rows": active_rows,
        "padded_rows": padded_rows,
        "n": n,
        "L": l_ram,
        "ell": ell,
        "lp": lp,
        "mul": mul,
        "div_rem": div_rem,
        "program_key_ms": program_key_ms,
        "trusted_precommit_ms": trusted_precommit_ms,
        "witness_ms": witness_ms,
        "prover_key_ms": prover_key_ms,
        "keys_ms": keys_ms,
        "preprocess_ms": program_key_ms + prover_key_ms,
        "prove_ms": prove_ms,
        "verify_ms": verify_ms,
        "proof_bytes": proof_bytes,
        "peak_rss_bytes": rss_bytes,
        "proof_sha256": proof_sha256,
        "public_verify_refused": public_verify_refused,
        "public_verify_error": public_verify_error,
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
    let result = match cli.pcs {
        PcsKind::WhirQuarter => run_with_backend::<DefaultHash>(&cli),
        PcsKind::WhirPerRole => run_with_backend::<PerRoleHash>(&cli),
        PcsKind::Flock => run_with_backend::<DefaultFlock>(&cli),
        PcsKind::Akita => run_with_backend::<Akita>(&cli),
    };
    match result {
        Ok(val) => {
            println!("{val}");
        }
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

    #[test]
    fn skipped_tracer_parity_reports_null_not_true() {
        let parity =
            check_tracer_parity(None, 578_424, &[1, 2, 3, 4], false).expect("skipped tracer ok");
        assert_eq!(
            parity,
            TracerParity {
                tracer_steps: None,
                outputs_match_tracer: None,
                steps_match_tracer: None,
            }
        );
        let v = json!({
            "tracer_steps": parity.tracer_steps,
            "outputs_match_tracer": parity.outputs_match_tracer,
            "steps_match_tracer": parity.steps_match_tracer,
        });
        assert_eq!(v["tracer_steps"], Value::Null);
        assert_eq!(v["outputs_match_tracer"], Value::Null);
        assert_eq!(v["steps_match_tracer"], Value::Null);
    }

    #[test]
    fn checked_tracer_parity_matches_and_rejects_mismatch() {
        let tr = TracerRun {
            halted: true,
            steps: 49_937,
            panicked: false,
            outputs: vec![1, 2, 3, 4],
        };
        let parity =
            check_tracer_parity(Some(&tr), 49_937, &[1, 2, 3, 4, 0, 0], false).expect("match ok");
        assert_eq!(
            parity,
            TracerParity {
                tracer_steps: Some(49_937),
                outputs_match_tracer: Some(true),
                steps_match_tracer: Some(true),
            }
        );

        assert!(check_tracer_parity(Some(&tr), 49_937, &[1, 2, 3, 9, 0, 0], false).is_err());
        let unhalted = TracerRun {
            halted: false,
            ..tr
        };
        assert!(check_tracer_parity(Some(&unhalted), 49_937, &[1, 2, 3, 4], false).is_err());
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

    fn cli_error(extra: &[&str]) -> Option<String> {
        let args: Vec<String> = ["--guest", "g", "--fixture", "f"]
            .iter()
            .chain(extra)
            .map(ToString::to_string)
            .collect();
        parse_cli(&args).err()
    }

    #[test]
    fn pcs_names_round_trip_and_unknown_names_list_every_backend() {
        for (name, kind) in [
            ("whir-quarter", PcsKind::WhirQuarter),
            ("whir-per-role", PcsKind::WhirPerRole),
            ("flock", PcsKind::Flock),
            ("akita", PcsKind::Akita),
        ] {
            assert_eq!(PcsKind::parse(name), Ok(kind));
            assert_eq!(kind.as_str(), name);
        }
        assert_eq!(PcsKind::parse("whir"), Ok(PcsKind::WhirQuarter));

        let error = PcsKind::parse("Akita").expect_err("names are case-sensitive");
        for name in ["whir-quarter", "whir-per-role", "flock", "akita"] {
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn cli_rejects_trace_only_with_proof_checks() {
        assert_eq!(cli_error(&[]), None);
        assert_eq!(cli_error(&["--trace-only"]), None);
        assert_eq!(
            cli_error(&["--run-negatives", "--check-public-refusal"]),
            None
        );
        assert!(cli_error(&["--trace-only", "--run-negatives"]).is_some());
        assert!(cli_error(&["--check-public-refusal", "--trace-only"]).is_some());
    }

    #[test]
    fn requested_keccak_module_must_observe_calls() {
        assert_eq!(check_keccak_calls(KeccakModuleArg::None, None), Ok(()));
        assert_eq!(
            check_keccak_calls(KeccakModuleArg::CheckedStores, Some(16)),
            Ok(())
        );
        for module in [
            KeccakModuleArg::CheckedStores,
            KeccakModuleArg::Shout,
            KeccakModuleArg::GkrCheckedStores,
            KeccakModuleArg::GkrShout,
        ] {
            assert!(check_keccak_calls(module, Some(0)).is_err(), "{module:?}");
        }
    }
}
