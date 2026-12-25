#!/usr/bin/env bash
# Reproducible synthetic CLOB benchmark suite for a16z/jolt prime-field CPU proving (Dory, BN254).
#
# Scope note: Uses 100% synthetic, deterministic, public fixtures only.
# a16z/jolt is built without its `zk` feature, so these proofs are NOT zero-knowledge.
#
# Usage:
#   ./scripts/run-jolt-benchmarks.sh [output-dir]   (default: bench-out/jolt)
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
RUNNER="$BASE_TARGET_DIR/jolt/release/jolt-runner"
GUESTS="$BASE_TARGET_DIR/guest-artifacts"
OUT_ROOT="$(abs_dir "${1:-$REPO_ROOT/bench-out/jolt}")"
FIX_DIR="$OUT_ROOT/fixtures"
LOG_DIR="$OUT_ROOT/logs"
RAW_JSONL="$LOG_DIR/jolt_raw.jsonl"

for guest in clob_slab clob_slab_sha256 clob_slab_blake3; do
  if [ ! -f "$GUESTS/$guest/program.elf" ]; then
    echo "error: missing guest ELF $GUESTS/$guest/program.elf (run ./scripts/build-guests.sh)" >&2
    exit 1
  fi
done
if [ ! -d "$REPO_ROOT/third_party/jolt" ]; then
  echo "error: missing third_party/jolt (run ./scripts/setup-provers.sh jolt)" >&2
  exit 1
fi

mkdir -p "$FIX_DIR" "$LOG_DIR"
: > "$RAW_JSONL"

echo "==> Building clob-cli and jolt-runner..." >&2
(cd "$REPO_ROOT" && CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
  cargo build --release --locked -p clob-cli)
(cd "$REPO_ROOT/prover/jolt-runner" && CARGO_TARGET_DIR="$BASE_TARGET_DIR/jolt" \
  RUSTUP_TOOLCHAIN="$TOOLCHAIN" RUSTFLAGS="-C target-cpu=native" cargo build --release --locked)

echo "==> Generating synthetic deterministic fixtures..." >&2
for n in 64 256 1024; do
  for h in keccak256 sha256 blake3; do
    "$CLOB_CLI" generate --workload balanced --orders "$n" --hash "$h" \
      --out "$FIX_DIR/balanced-${n}-${h}" >/dev/null
  done
done

# Run one fresh process and append annotated JSON line to RAW_JSONL.
run_one() {
  local exp_id="$1"
  local cond="$2"
  local iter_tag="$3"
  local threads="$4"
  local guest="$5"
  local fx_name="$6"
  shift 6

  local fx="$FIX_DIR/$fx_name"
  local json
  json="$(RAYON_NUM_THREADS="$threads" "$RUNNER" \
    --guest "$GUESTS/$guest" \
    --fixture "$fx" \
    --expected-output "$fx/expected_output.bin" \
    "$@")"

  echo "$json" | jq -c \
    --arg exp "$exp_id" \
    --arg cond "$cond" \
    --arg iter "$iter_tag" \
    '. + {experiment: $exp, condition: $cond, iteration: $iter}' \
    >> "$RAW_JSONL"
}

# Block 1: Inline hash comparison (T=16, alternating keccak256 / sha256 / blake3). The first
# measured N=1024 process of each hash also runs the 5 tamper controls after proving.
for n in 64 256 1024; do
  echo "==> [jolt_hash_N${n}] warmup + 5 alternating fresh processes per hash" >&2
  for iter in warmup rep1 rep2 rep3 rep4 rep5; do
    negatives=()
    if [ "$n" -eq 1024 ] && [ "$iter" = rep1 ]; then
      negatives=(--run-negatives)
    fi
    run_one "jolt_hash_N${n}" keccak256_inline "$iter" 16 clob_slab \
      "balanced-${n}-keccak256" ${negatives[@]+"${negatives[@]}"}
    run_one "jolt_hash_N${n}" sha256_inline "$iter" 16 clob_slab_sha256 \
      "balanced-${n}-sha256" ${negatives[@]+"${negatives[@]}"}
    run_one "jolt_hash_N${n}" blake3_inline "$iter" 16 clob_slab_blake3 \
      "balanced-${n}-blake3" ${negatives[@]+"${negatives[@]}"}
  done
done

# Block 2: Thread scaling — RAYON_NUM_THREADS in {16, 24, 32} (balanced-1024, Keccak-256)
echo "==> [jolt_threads_N1024] warmup + 3 alternating fresh processes per T in {16, 24, 32}" >&2
for iter in warmup rep1 rep2 rep3; do
  for t in 16 24 32; do
    run_one jolt_threads_N1024 "T=${t}" "$iter" "$t" clob_slab balanced-1024-keccak256
  done
done

echo "==> Done! Raw JSONL written to $RAW_JSONL ($(wc -l < "$RAW_JSONL" | tr -d ' ') rows)" >&2
