#!/usr/bin/env bash
# Reproducible synthetic CLOB benchmark suite for a16z/jolt CPU proving with the Akita lattice
# (Module-SIS) commitment backend.
#
# Scope note: Uses 100% synthetic, deterministic, public fixtures only.
# Akita proofs are transparent, NOT zero-knowledge: upstream refuses to build `akita` with `zk`.
#
# Usage:
#   ./scripts/run-jolt-akita-benchmarks.sh [--samples N] [output-dir]
#
#   --samples N   Measured fresh processes per condition, after 1 warmup (default: 3)
#   output-dir    Default: bench-out/jolt-akita
set -euo pipefail

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

abs_dir() {
  local dir="$1"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAMPLES=3
OUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --samples)
      if [[ $# -lt 2 ]]; then
        echo "error: missing value for $1" >&2
        exit 2
      fi
      SAMPLES="$2"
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
if ! [[ "$SAMPLES" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: --samples must be a positive integer, got '$SAMPLES'" >&2
  exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "error: jq is required to annotate raw benchmark rows" >&2
  exit 1
fi

TOOLCHAIN="${VERIFY_TOOLCHAIN:-1.101.0}"
BASE_TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}")"
CLOB_CLI="$BASE_TARGET_DIR/release/clob-cli"
RUNNER="$BASE_TARGET_DIR/jolt-akita/release/jolt-akita-runner"
GUESTS="$BASE_TARGET_DIR/guest-artifacts"
OUT_ROOT="$(abs_dir "${OUT_DIR:-$REPO_ROOT/bench-out/jolt-akita}")"
FIX_DIR="$OUT_ROOT/fixtures"
LOG_DIR="$OUT_ROOT/logs"
RAW_JSONL="$LOG_DIR/jolt_akita_raw.jsonl"

"$REPO_ROOT/scripts/check-guest-elfs.sh" "$GUESTS" clob_slab clob_slab_sha256 clob_slab_blake3
if [ ! -d "$REPO_ROOT/third_party/jolt" ]; then
  echo "error: missing third_party/jolt (run ./scripts/setup-provers.sh jolt)" >&2
  exit 1
fi

mkdir -p "$FIX_DIR" "$LOG_DIR"
: > "$RAW_JSONL"

echo "==> Building clob-cli and jolt-akita-runner..." >&2
(cd "$REPO_ROOT" && CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
  cargo build --release --locked -p clob-cli)
(cd "$REPO_ROOT/prover/jolt-akita-runner" && CARGO_TARGET_DIR="$BASE_TARGET_DIR/jolt-akita" \
  RUSTUP_TOOLCHAIN="$TOOLCHAIN" RUSTFLAGS="-C target-cpu=native" cargo build --release --locked)

echo "==> Generating synthetic deterministic fixtures..." >&2
for n in 64 256 1024; do
  for h in keccak256 sha256 blake3; do
    "$CLOB_CLI" generate --workload balanced --orders "$n" --hash "$h" \
      --out "$FIX_DIR/balanced-${n}-${h}" >/dev/null
  done
done

ITERATIONS=(warmup)
for ((rep = 1; rep <= SAMPLES; rep++)); do
  ITERATIONS+=("rep$rep")
done

# Run one fresh process and append its annotated JSON line to RAW_JSONL.
run_one() {
  local exp_id="$1"
  local cond="$2"
  local iter_tag="$3"
  local threads="$4"
  local guest="$5"
  local fx="$FIX_DIR/$6"
  shift 6

  local json
  json="$(RAYON_NUM_THREADS="$threads" "$RUNNER" \
    --guest "$GUESTS/$guest" \
    --fixture "$fx" \
    --expected-output "$fx/expected_output.bin" \
    "$@")"

  jq -c \
    --arg exp "$exp_id" \
    --arg cond "$cond" \
    --arg iter "$iter_tag" \
    '. + {experiment: $exp, condition: $cond, iteration: $iter}' \
    <<< "$json" >> "$RAW_JSONL"
}

# Block 1: Order-count scaling (T=32, inline Keccak-256)
echo "==> [akita_scaling] warmup + $SAMPLES alternating fresh processes per N in {64, 256, 1024}" >&2
for iter in "${ITERATIONS[@]}"; do
  for n in 64 256 1024; do
    run_one akita_scaling "N=${n}" "$iter" 32 clob_slab "balanced-${n}-keccak256"
  done
done

# Block 2: Thread scaling — RAYON_NUM_THREADS in {16, 24, 32} (balanced-256, Keccak-256)
echo "==> [akita_threads_N256] warmup + $SAMPLES alternating fresh processes per T in {16, 24, 32}" >&2
for iter in "${ITERATIONS[@]}"; do
  for t in 16 24 32; do
    run_one akita_threads_N256 "T=${t}" "$iter" "$t" clob_slab balanced-256-keccak256
  done
done

# Block 3: Inline hash comparison (balanced-256, T=32)
echo "==> [akita_hash_N256] warmup + $SAMPLES alternating fresh processes per hash" >&2
for iter in "${ITERATIONS[@]}"; do
  run_one akita_hash_N256 keccak256_inline "$iter" 32 clob_slab balanced-256-keccak256
  run_one akita_hash_N256 sha256_inline "$iter" 32 clob_slab_sha256 balanced-256-sha256
  run_one akita_hash_N256 blake3_inline "$iter" 32 clob_slab_blake3 balanced-256-blake3
done

# Block 4: Tamper controls
echo "==> [negatives] tamper controls and honest re-verification" >&2
run_one negatives jolt-akita check 32 clob_slab balanced-64-keccak256 --run-negatives

echo "==> Done! Raw JSONL written to $RAW_JSONL ($(wc -l < "$RAW_JSONL" | tr -d ' ') rows)" >&2
