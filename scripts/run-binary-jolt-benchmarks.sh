#!/usr/bin/env bash
# Reproducible synthetic CLOB benchmark suite for a16z/binary-jolt (Strict RV64I + Xkeccak, WHIR).
#
# Scope note: Uses 100% synthetic, deterministic, public fixtures only.
# a16z/binary-jolt is an experimental research prototype and is NOT zero-knowledge.
#
# Usage:
#   ./scripts/run-binary-jolt-benchmarks.sh [output-dir]   (default: bench-out/binary-jolt)
set -euo pipefail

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
TOOLCHAIN="${VERIFY_TOOLCHAIN:-1.99.1}"
BASE_TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}")"
CLOB_CLI="$BASE_TARGET_DIR/release/clob-cli"
RUNNER="$BASE_TARGET_DIR/binary-jolt/release/binary-jolt-runner"
GUEST="$BASE_TARGET_DIR/guest-artifacts/clob_slab_bj"
OUT_ROOT="$(abs_dir "${1:-$REPO_ROOT/bench-out/binary-jolt}")"
FIX_DIR="$OUT_ROOT/fixtures"
LOG_DIR="$OUT_ROOT/logs"
RAW_JSONL="$LOG_DIR/binary_jolt_raw.jsonl"

if [ ! -f "$GUEST/program.elf" ]; then
  echo "error: missing guest ELF $GUEST/program.elf (run ./scripts/build-binary-jolt-guest.sh)" >&2
  exit 1
fi
if [ ! -d "$REPO_ROOT/third_party/binary-jolt" ]; then
  echo "error: missing third_party/binary-jolt (run ./scripts/setup-provers.sh binary-jolt)" >&2
  exit 1
fi

mkdir -p "$FIX_DIR" "$LOG_DIR"
: > "$RAW_JSONL"

echo "==> Building clob-cli and binary-jolt-runner..." >&2
(cd "$REPO_ROOT" && CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
  cargo build --release --locked -p clob-cli)
(cd "$REPO_ROOT/prover/binary-jolt-runner" && CARGO_TARGET_DIR="$BASE_TARGET_DIR/binary-jolt" \
  RUSTUP_TOOLCHAIN="$TOOLCHAIN" RUSTFLAGS="-C target-cpu=native" cargo build --release --locked)

echo "==> Generating synthetic deterministic fixtures..." >&2
for n in 8 64 256 1024; do
  "$CLOB_CLI" generate --workload balanced --orders "$n" \
    --out "$FIX_DIR/balanced-${n}-keccak256" >/dev/null
done

# Run one fresh process and append annotated JSON line to RAW_JSONL.
run_one() {
  local exp_id="$1"
  local cond="$2"
  local iter_tag="$3"
  local threads="$4"
  local fx_name="$5"
  shift 5

  local fx="$FIX_DIR/$fx_name"
  local json
  json="$(RAYON_NUM_THREADS="$threads" "$RUNNER" \
    --guest "$GUEST" \
    --fixture "$fx" \
    --expected-output "$fx/expected_output.bin" \
    --config rv64i_xkeccak \
    "$@")"

  echo "$json" | jq -c \
    --arg exp "$exp_id" \
    --arg cond "$cond" \
    --arg iter "$iter_tag" \
    '. + {experiment: $exp, condition: $cond, iteration: $iter}' \
    >> "$RAW_JSONL"
}

# Block 1: Order-count scaling N in {8, 64, 256, 1024} (T=16). The first measured process of each
# N >= 64 also runs the 5 tamper controls after proving.
for n in 8 64 256 1024; do
  echo "==> [bj_scaling_balanced] N=${n}: warmup + 5 fresh processes" >&2
  for iter in warmup rep1 rep2 rep3 rep4 rep5; do
    negatives=()
    if [ "$n" -ge 64 ] && [ "$iter" = rep1 ]; then
      negatives=(--run-negatives)
    fi
    run_one bj_scaling_balanced "N=${n}" "$iter" 16 "balanced-${n}-keccak256" \
      ${negatives[@]+"${negatives[@]}"}
  done
done

# Block 2: Thread scaling — RAYON_NUM_THREADS in {16, 24, 32} (balanced-1024)
echo "==> [bj_threads_N1024] warmup + 5 alternating fresh processes per T in {16, 24, 32}" >&2
for iter in warmup rep1 rep2 rep3 rep4 rep5; do
  for t in 16 24 32; do
    run_one bj_threads_N1024 "T=${t}" "$iter" "$t" balanced-1024-keccak256
  done
done

echo "==> Done! Raw JSONL written to $RAW_JSONL ($(wc -l < "$RAW_JSONL" | tr -d ' ') rows)" >&2
