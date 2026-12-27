#!/usr/bin/env bash
# Reproducible synthetic CLOB benchmark and paired alternating ablation suite for nullstar.
#
# Scope note: Uses 100% synthetic, deterministic, public fixtures only.
# LayerZero-Labs/nullstar is an experimental research prototype and is NOT zero-knowledge.
#
# Usage:
#   ./scripts/run-nullstar-benchmarks.sh [--pcs BACKEND] [output-dir]   (default: bench-out/nullstar)
#
#   --pcs BACKEND   Skip the full suite and only sweep N in {64, 256, 1024} on one commitment
#                   backend (whir-quarter, whir-per-role, flock, or akita), with inline Keccak and
#                   with --keccak-module checked-stores, followed by the tamper controls.
set -euo pipefail

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

ONLY_PCS=""
OUT_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --pcs)
      case "${2:-}" in
        whir-quarter|whir-per-role|flock|akita) ONLY_PCS="$2" ;;
        *)
          echo "error: --pcs expects whir-quarter, whir-per-role, flock, or akita, got '${2:-}'" >&2
          exit 2
          ;;
      esac
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      OUT_DIR="$1"
      shift
      ;;
  esac
done

if ! command -v jq >/dev/null 2>&1; then
  echo "error: jq is required to annotate raw benchmark rows" >&2
  exit 1
fi

abs_dir() {
  local dir="$1"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN="${VERIFY_TOOLCHAIN:-1.101.0}"
NULLSTAR_TOOLCHAIN="${NULLSTAR_TOOLCHAIN:-1.95.0}"
BASE_TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}")"
CLOB_CLI="$BASE_TARGET_DIR/release/clob-cli"
RUNNER="$BASE_TARGET_DIR/nullstar/release/nullstar-runner"
GUESTS="$BASE_TARGET_DIR/guest-artifacts"
OUT_ROOT="$(abs_dir "${OUT_DIR:-$REPO_ROOT/bench-out/nullstar}")"
FIX_DIR="$OUT_ROOT/fixtures"
LOG_DIR="$OUT_ROOT/logs"
RAW_JSONL="$LOG_DIR/nullstar_raw.jsonl"
SCRATCH_ROOT="$OUT_ROOT/scratch"

"$REPO_ROOT/scripts/check-guest-elfs.sh" "$GUESTS" clob_slab clob_slab_feemul clob_slab_perorder \
  clob_btreemap clob_trusted clob_slab_sha256 clob_slab_blake3 clob_slab_keccak_advice
if [ ! -d "$REPO_ROOT/third_party/nullstar" ]; then
  echo "error: missing third_party/nullstar (run ./scripts/setup-provers.sh nullstar)" >&2
  exit 1
fi

# Without this cache every --pcs akita process plans its schedule again, for up to 40 s.
export BINARY_SOURCE_CATALOG_CACHE="$OUT_ROOT/akita-catalogs"
unset MAGNETAR_AKITA_SETUP_DIR
mkdir -p "$FIX_DIR" "$LOG_DIR" "$SCRATCH_ROOT" "$BINARY_SOURCE_CATALOG_CACHE"
: > "$RAW_JSONL"

echo "==> Building clob-cli and nullstar-runner..." >&2
(cd "$REPO_ROOT" && CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
  cargo build --release --locked -p clob-cli)
(cd "$REPO_ROOT/prover/nullstar-runner" && CARGO_TARGET_DIR="$BASE_TARGET_DIR/nullstar" \
  RUSTUP_TOOLCHAIN="$NULLSTAR_TOOLCHAIN" RUSTFLAGS="-C target-cpu=native" cargo build --release --locked)

gen_fixture() {
  local workload="$1"
  local orders="$2"
  local name="$3"
  shift 3
  local dir="$FIX_DIR/$name"
  if [ ! -f "$dir/input.bin" ]; then
    "$CLOB_CLI" generate --workload "$workload" --orders "$orders" --out "$dir" "$@" >/dev/null
  fi
}

echo "==> Generating synthetic deterministic fixtures..." >&2
for w in balanced resting sweeping; do
  for n in 8 64 256 1024; do
    gen_fixture "$w" "$n" "${w}-${n}"
  done
done
for n in 8 64 256 1024; do
  gen_fixture balanced "$n" "balanced-${n}-perorder" --per-order
done
gen_fixture balanced 87 "balanced-87"
gen_fixture balanced 88 "balanced-88"
gen_fixture balanced 64 "balanced-64-trusted" --trusted-seed-byte 170
for n in 64 256 1024; do
  for h in keccak256 sha256 blake3; do
    gen_fixture balanced "$n" "balanced-${n}-${h}" --hash "$h"
  done
done

# Run one fresh process and append annotated JSON line to RAW_JSONL.
run_one() {
  local exp_id="$1"
  local cond="$2"
  local iter_tag="$3"
  local threads="$4"
  local pcs="$5"
  local mode="$6"
  local guest="$7"
  local fx_name="$8"
  local exp_file="$9"
  shift 9

  local fx="$FIX_DIR/$fx_name"
  local scratch="$SCRATCH_ROOT/${exp_id}_${cond}_${iter_tag}_$$"
  local raw_bytes input_bytes
  raw_bytes="$(wc -c < "$fx/batch.raw" | tr -d ' ')"
  input_bytes="$(wc -c < "$fx/input.bin" | tr -d ' ')"

  local json
  json="$(RAYON_NUM_THREADS="$threads" "$RUNNER" \
    --guest "$GUESTS/$guest" \
    --fixture "$fx" \
    --expected-output "$fx/$exp_file" \
    --scratch "$scratch" \
    --pcs "$pcs" \
    --mode "$mode" \
    "$@")"
  rm -rf "$scratch"

  # The Akita backend also prints planner diagnostics to stdout; the result row is the last line.
  tail -n 1 <<< "$json" | jq -c \
    --arg exp "$exp_id" \
    --arg cond "$cond" \
    --arg iter "$iter_tag" \
    --argjson raw_bytes "$raw_bytes" \
    --argjson input_bin_bytes "$input_bytes" \
    '. + {experiment: $exp, condition: $cond, iteration: $iter, raw_bytes: $raw_bytes, input_bin_bytes: $input_bin_bytes}' \
    >> "$RAW_JSONL"
}

run_alternating_pair() {
  local exp_id="$1"
  local label_a="$2" threads_a="$3" pcs_a="$4" mode_a="$5" guest_a="$6" fx_a="$7" expf_a="$8"
  local label_b="$9" threads_b="${10}" pcs_b="${11}" mode_b="${12}" guest_b="${13}" fx_b="${14}" expf_b="${15}"

  echo "==> [$exp_id] warmup + 5 alternating fresh-process pairs: $label_a vs $label_b" >&2
  for iter in warmup rep1 rep2 rep3 rep4 rep5; do
    run_one "$exp_id" "$label_a" "$iter" "$threads_a" "$pcs_a" "$mode_a" "$guest_a" "$fx_a" "$expf_a"
    run_one "$exp_id" "$label_b" "$iter" "$threads_b" "$pcs_b" "$mode_b" "$guest_b" "$fx_b" "$expf_b"
  done
}

if [[ -n "$ONLY_PCS" ]]; then
  for n in 64 256 1024; do
    echo "==> [pcs_${ONLY_PCS}_N${n}] warmup + 5 alternating fresh processes per Keccak path" >&2
    for iter in warmup rep1 rep2 rep3 rep4 rep5; do
      run_one "pcs_${ONLY_PCS}_N${n}" keccak256_inline "$iter" 16 "$ONLY_PCS" full clob_slab \
        "balanced-${n}" expected_output.bin
      run_one "pcs_${ONLY_PCS}_N${n}" keccak256_checked "$iter" 16 "$ONLY_PCS" full \
        clob_slab_keccak_advice "balanced-${n}" expected_output.bin --keccak-module checked-stores
    done
  done
  run_one "negatives_${ONLY_PCS}" keccak256_inline check 16 "$ONLY_PCS" full clob_slab \
    balanced-64 expected_output.bin --check-public-refusal --run-negatives
  run_one "negatives_${ONLY_PCS}" keccak256_checked check 16 "$ONLY_PCS" full \
    clob_slab_keccak_advice balanced-64 expected_output.bin --keccak-module checked-stores \
    --check-public-refusal --run-negatives
  echo "==> Done! Raw JSONL written to $RAW_JSONL ($(wc -l < "$RAW_JSONL" | tr -d ' ') rows)" >&2
  exit 0
fi

# Block 1: Order-count scaling sweep N in {8, 64, 256, 1024} (balanced, clob_slab, WHIR quarter, T=16)
echo "==> [scaling_balanced] N in {8, 64, 256, 1024} (1 warmup + 5 measured fresh processes each)" >&2
for iter in warmup rep1 rep2 rep3 rep4 rep5; do
  for n in 8 64 256 1024; do
    run_one "scaling_balanced" "N=${n}" "$iter" 16 whir-quarter full clob_slab "balanced-${n}" expected_output.bin
  done
done

# Block 2: Bisected 2^17 -> 2^18 padding cliff (N=87 vs N=88, balanced, clob_slab). The published
# campaign crossed it one step earlier (N=85 vs N=86) because its guest ran ~7% more steps.
run_alternating_pair "padding_cliff_17_18" \
  "N=87(n=17)" 16 whir-quarter full clob_slab balanced-87 expected_output.bin \
  "N=88(n=18)" 16 whir-quarter full clob_slab balanced-88 expected_output.bin

# Block 3: Data-structure comparison — Flat bounded slab vs BTreeMap on identical order flow
run_alternating_pair "ds_resting_1024" \
  "slab"     16 whir-quarter full clob_slab     resting-1024  expected_output.bin \
  "btreemap" 16 whir-quarter full clob_btreemap resting-1024  expected_output.bin

run_alternating_pair "ds_sweeping_256" \
  "slab"     16 whir-quarter full clob_slab     sweeping-256  expected_output.bin \
  "btreemap" 16 whir-quarter full clob_btreemap sweeping-256  expected_output.bin

run_alternating_pair "ds_sweeping_1024" \
  "slab"     16 whir-quarter full clob_slab     sweeping-1024 expected_output.bin \
  "btreemap" 16 whir-quarter full clob_btreemap sweeping-1024 expected_output.bin

run_alternating_pair "ds_balanced_1024" \
  "slab"     16 whir-quarter full clob_slab     balanced-1024 expected_output.bin \
  "btreemap" 16 whir-quarter full clob_btreemap balanced-1024 expected_output.bin

# Block 4: RV64M M-lane comparison — mul=0 (ell=0) vs widening u128 fee MUL (ell>0)
run_alternating_pair "mul_balanced_64" \
  "mul0(ell=0)"  16 whir-quarter full clob_slab        balanced-64 expected_output.bin \
  "feemul(ell>0)" 16 whir-quarter full clob_slab_feemul balanced-64 expected_output_feemul.bin

run_alternating_pair "mul_balanced_1024" \
  "mul0(ell=0)"  16 whir-quarter full clob_slab        balanced-1024 expected_output.bin \
  "feemul(ell>0)" 16 whir-quarter full clob_slab_feemul balanced-1024 expected_output_feemul.bin

# Block 5: Commitment cadence — Batch commitment vs Per-Order Keccak-256 commitment (Jolt inline)
run_alternating_pair "commit_balanced_64" \
  "batch_commit"    16 whir-quarter full clob_slab          balanced-64          expected_output.bin \
  "perorder_commit" 16 whir-quarter full clob_slab_perorder balanced-64-perorder expected_output.bin

run_alternating_pair "commit_balanced_256" \
  "batch_commit"    16 whir-quarter full clob_slab          balanced-256          expected_output.bin \
  "perorder_commit" 16 whir-quarter full clob_slab_perorder balanced-256-perorder expected_output.bin

run_alternating_pair "commit_balanced_1024" \
  "batch_commit"    16 whir-quarter full clob_slab          balanced-1024          expected_output.bin \
  "perorder_commit" 16 whir-quarter full clob_slab_perorder balanced-1024-perorder expected_output.bin

# Block 6a: Thread scaling — RAYON_NUM_THREADS in {16, 24, 32} (balanced-256 n=19 and balanced-1024 n=21)
echo "==> [threads_256] alternating T in {16, 24, 32} on balanced-256 (n=19)" >&2
for iter in warmup rep1 rep2 rep3 rep4 rep5; do
  for t in 16 24 32; do
    run_one "threads_256" "T=${t}" "$iter" "$t" whir-quarter full clob_slab balanced-256 expected_output.bin
  done
done

echo "==> [threads_1024] alternating T in {16, 24, 32} on balanced-1024 (n=21)" >&2
for iter in warmup rep1 rep2 rep3 rep4 rep5; do
  for t in 16 24 32; do
    run_one "threads_1024" "T=${t}" "$iter" "$t" whir-quarter full clob_slab balanced-1024 expected_output.bin
  done
done

# Block 6b: PCS comparison — WHIR quarter vs flock (full mode, balanced-256 n=19 and balanced-1024 n=21)
run_alternating_pair "pcs_full_256" \
  "whir-quarter" 16 whir-quarter full clob_slab balanced-256 expected_output.bin \
  "flock"        16 flock        full clob_slab balanced-256 expected_output.bin

run_alternating_pair "pcs_full_1024" \
  "whir-quarter" 16 whir-quarter full clob_slab balanced-1024 expected_output.bin \
  "flock"        16 flock        full clob_slab balanced-1024 expected_output.bin

# Block 6c: PCS comparison — WHIR quarter vs WHIR per-role vs flock (committed + trusted-advice 3-slot mode)
echo "==> [pcs_committed_trusted] alternating whir-quarter / whir-per-role / flock on clob_trusted" >&2
for iter in warmup rep1 rep2 rep3 rep4 rep5; do
  for pcs in whir-quarter whir-per-role flock; do
    run_one "pcs_committed_trusted" "$pcs" "$iter" 16 "$pcs" committed clob_trusted balanced-64-trusted expected_output.bin
  done
done

# Block 7: Negative controls & public verify refusal check
echo "==> [negatives] running 5 CLOB tamper controls + C_T tamper + public verify refusal" >&2
run_one "negatives_full" "clob_slab_64" "check" 16 whir-quarter full clob_slab balanced-64 expected_output.bin --check-public-refusal --run-negatives
run_one "negatives_committed_trusted" "clob_trusted_64" "check" 16 whir-quarter committed clob_trusted balanced-64-trusted expected_output.bin --check-public-refusal --run-negatives

# Block 8: Hash family & dedicated Keccak advice — keccak256 / sha256 / blake3 inline vs
# --keccak-module checked-stores / gkr-checked-stores. The first measured N=1024 process of each
# condition also runs the 5 tamper controls after proving.
for n in 64 256 1024; do
  echo "==> [hash_ablation_N${n}] warmup + 5 alternating fresh processes per hash path" >&2
  for iter in warmup rep1 rep2 rep3 rep4 rep5; do
    negatives=()
    if [ "$n" -eq 1024 ] && [ "$iter" = rep1 ]; then
      negatives=(--run-negatives)
    fi
    while read -r cond guest hash module; do
      run_one "hash_ablation_N${n}" "$cond" "$iter" 16 whir-quarter full "$guest" \
        "balanced-${n}-${hash}" expected_output.bin \
        --keccak-module "$module" ${negatives[@]+"${negatives[@]}"}
    done <<'CONDITIONS'
keccak256_inline clob_slab keccak256 none
sha256_inline clob_slab_sha256 sha256 none
blake3_inline clob_slab_blake3 blake3 none
keccak256_checked clob_slab_keccak_advice keccak256 checked-stores
keccak256_gkr_checked clob_slab_keccak_advice keccak256 gkr-checked-stores
CONDITIONS
  done
done

echo "==> Done! Raw JSONL written to $RAW_JSONL ($(wc -l < "$RAW_JSONL" | tr -d ' ') rows)" >&2
