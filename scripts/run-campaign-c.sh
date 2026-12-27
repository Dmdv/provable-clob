#!/usr/bin/env bash
# Campaign C: all 5 prover stacks on the guest ELFs tracked in scripts/guest-elf-manifest.tsv.
#
#   jolt Dory | jolt Akita | nullstar Akita | nullstar WHIR | binary-jolt WHIR
#
# Scope note: Uses 100% synthetic, deterministic, public fixtures only. None of the measured
# configurations is zero-knowledge.
#
# Usage:
#   ./scripts/run-campaign-c.sh [--samples N] [--min-idle PCT] [--blocks LIST] [--output-dir DIR]
#
#   --samples N        Measured fresh processes per condition, after 1 warmup (default: 3)
#   --min-idle PCT     Accept a process only if the host CPU was at least PCT% idle right before and
#                      right after it: wait for that before starting, and repeat the process if other
#                      load arrived meanwhile (default: 0, accept everything). Gives up after 5
#                      repeats of one process, or 30 minutes of waiting for it.
#   --blocks LIST      Comma-separated subset, run in this order (default: all):
#                        plan              nullstar Akita schedule catalogs, needed once per DIR
#                        headline-t32      all stacks, N in {64, 256, 1024}, 32 threads
#                        headline-t16      all stacks, N = 1024, 16 threads
#                        jolt-akita        jolt Akita thread sweep and hash comparison, N = 256
#                        nullstar-threads  nullstar Akita thread sweep, N = 256
#                        negatives         tamper controls of both Akita stacks
#   --output-dir DIR   Default: bench-out/campaign-c
#
# Writes campaign-c-{jolt-akita,nullstar-akita,matched-headline,t16-headline,negatives}.jsonl to DIR,
# replacing earlier ones, so give a partial run its own DIR. Every sequential row records both idle
# percentages.
set -euo pipefail

usage() {
  sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
}

abs_dir() {
  local dir="$1"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAMPLES=3
MIN_IDLE=0
MAX_REPEATS=5
MAX_IDLE_PROBES=1800
ALL_BLOCKS="plan,headline-t32,headline-t16,jolt-akita,nullstar-threads,negatives"
BLOCKS="$ALL_BLOCKS"
OUT_DIR="$REPO_ROOT/bench-out/campaign-c"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --samples|--min-idle|--blocks|--output-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: missing value for $1" >&2
        exit 2
      fi
      case "$1" in
        --samples) SAMPLES="$2" ;;
        --min-idle) MIN_IDLE="$2" ;;
        --blocks) BLOCKS="$2" ;;
        --output-dir) OUT_DIR="$2" ;;
      esac
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done
if ! [[ "$SAMPLES" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: --samples must be a positive integer, got '$SAMPLES'" >&2
  exit 2
fi
if ! [[ "$MIN_IDLE" =~ ^[1-9]?[0-9]$ ]]; then
  echo "error: --min-idle must be a percentage from 0 to 99, got '$MIN_IDLE'" >&2
  exit 2
fi
for block in ${BLOCKS//,/ }; do
  if [[ ",$ALL_BLOCKS," != *",$block,"* ]]; then
    echo "error: unknown block '$block'; expected a subset of $ALL_BLOCKS" >&2
    exit 2
  fi
done
if ! command -v jq >/dev/null 2>&1; then
  echo "error: jq is required to annotate raw benchmark rows" >&2
  exit 1
fi

TOOLCHAIN="${VERIFY_TOOLCHAIN:-1.101.0}"
NULLSTAR_TOOLCHAIN="${NULLSTAR_TOOLCHAIN:-1.95.0}"
BASE_TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}")"
CLOB_CLI="$BASE_TARGET_DIR/release/clob-cli"
GUESTS="$BASE_TARGET_DIR/guest-artifacts"
OUT_ROOT="$(abs_dir "$OUT_DIR")"
FIX_DIR="$OUT_ROOT/fixtures"
SCRATCH_ROOT="$OUT_ROOT/scratch"
JOLT_AKITA_JSONL="$OUT_ROOT/campaign-c-jolt-akita.jsonl"
NULLSTAR_AKITA_JSONL="$OUT_ROOT/campaign-c-nullstar-akita.jsonl"
MATCHED_JSONL="$OUT_ROOT/campaign-c-matched-headline.jsonl"
T16_JSONL="$OUT_ROOT/campaign-c-t16-headline.jsonl"
NEGATIVES_JSONL="$OUT_ROOT/campaign-c-negatives.jsonl"

"$REPO_ROOT/scripts/check-guest-elfs.sh" "$GUESTS" \
  clob_slab clob_slab_sha256 clob_slab_blake3 clob_slab_keccak_advice clob_slab_bj
for checkout in jolt nullstar binary-jolt; do
  if [ ! -d "$REPO_ROOT/third_party/$checkout" ]; then
    echo "error: missing third_party/$checkout (run ./scripts/setup-provers.sh)" >&2
    exit 1
  fi
done

# nullstar plans its Akita schedule in every process, for up to 40 s, unless this cache holds it. The
# loaded catalog must still match the row digest pinned upstream, and proofs are byte-identical.
export BINARY_SOURCE_CATALOG_CACHE="$OUT_ROOT/akita-catalogs"
unset MAGNETAR_AKITA_SETUP_DIR
selected() {
  [[ ",$BLOCKS," == *",$1,"* ]]
}
if selected plan; then
  rm -rf "$BINARY_SOURCE_CATALOG_CACHE"
fi
mkdir -p "$FIX_DIR" "$SCRATCH_ROOT" "$BINARY_SOURCE_CATALOG_CACHE"
: > "$JOLT_AKITA_JSONL"
: > "$NULLSTAR_AKITA_JSONL"
: > "$MATCHED_JSONL"
: > "$T16_JSONL"
: > "$NEGATIVES_JSONL"

echo "==> Building clob-cli and all 4 prover runners..." >&2
(cd "$REPO_ROOT" && CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
  cargo build --release --locked -p clob-cli)
build_runner() {
  (cd "$REPO_ROOT/prover/$1-runner" && CARGO_TARGET_DIR="$BASE_TARGET_DIR/$1" \
    RUSTUP_TOOLCHAIN="$2" RUSTFLAGS="-C target-cpu=native" cargo build --release --locked)
}
build_runner jolt "$TOOLCHAIN"
build_runner jolt-akita "$TOOLCHAIN"
build_runner nullstar "$NULLSTAR_TOOLCHAIN"
build_runner binary-jolt "$TOOLCHAIN"

echo "==> Generating synthetic deterministic fixtures..." >&2
for n in 64 256 1024; do
  "$CLOB_CLI" generate --workload balanced --orders "$n" --out "$FIX_DIR/balanced-${n}" >/dev/null
done
for h in sha256 blake3; do
  "$CLOB_CLI" generate --workload balanced --orders 256 --hash "$h" \
    --out "$FIX_DIR/balanced-256-${h}" >/dev/null
done

ITERATIONS=(warmup)
for ((rep = 1; rep <= SAMPLES; rep++)); do
  ITERATIONS+=("rep$rep")
done

# CPU idle percentage over one second, or `null` where neither tool exists.
host_idle_pct() {
  local idle=""
  if [[ "$(uname -s)" == Darwin ]]; then
    idle="$(iostat -c 2 -w 1 | tail -n 1 | awk '{ print $(NF - 3) }')"
  elif command -v vmstat >/dev/null 2>&1; then
    idle="$(vmstat 1 2 | tail -n 1 | awk '{ print $15 }')"
  fi
  if [[ "$idle" =~ ^[0-9]+$ ]]; then echo "$idle"; else echo null; fi
}

idle_enough() {
  [[ "$MIN_IDLE" -eq 0 ]] || [[ "$1" != null && "$1" -ge "$MIN_IDLE" ]]
}

if [[ "$MIN_IDLE" -gt 0 && "$(host_idle_pct)" == null ]]; then
  echo "error: --min-idle needs iostat (macOS) or vmstat (Linux)" >&2
  exit 1
fi

# The idle percentage measured after one process is also the "before" value of the next.
HOST_IDLE=null
REPEATED=0

# Runs one process until its host load is acceptable. Sets RUN_OUT, IDLE_BEFORE and IDLE_AFTER.
# Under a gate, a failed probe counts as a busy host. Both loops are bounded, so a host that stays
# busy or a probe that stays broken ends the campaign with an error.
run_gated() {
  local probes=0 repeats=0
  while true; do
    if [[ "$MIN_IDLE" -eq 0 && "$HOST_IDLE" == null ]]; then
      HOST_IDLE="$(host_idle_pct)"
    fi
    while ! idle_enough "$HOST_IDLE"; do
      if [[ "$probes" -ge "$MAX_IDLE_PROBES" ]]; then
        echo "error: the host was not $MIN_IDLE% idle in $MAX_IDLE_PROBES one-second probes" >&2
        exit 1
      fi
      HOST_IDLE="$(host_idle_pct)"
      probes=$((probes + 1))
    done
    IDLE_BEFORE="$HOST_IDLE"
    RUN_OUT="$("$@")"
    HOST_IDLE="$(host_idle_pct)"
    IDLE_AFTER="$HOST_IDLE"
    if idle_enough "$IDLE_AFTER"; then return; fi
    if [[ "$repeats" -ge "$MAX_REPEATS" ]]; then
      echo "error: other host load interrupted $((repeats + 1)) runs of one process: $*" >&2
      exit 1
    fi
    repeats=$((repeats + 1))
    REPEATED=$((REPEATED + 1))
  done
}

# Run one fresh process and append its annotated JSON line to <log>.
# Usage: run_one <experiment> <condition> <iteration> <threads> <orders> <fixture> <log> <command>...
run_one() {
  local exp_id="$1" cond="$2" iter_tag="$3" threads="$4" n="$5" fx="$FIX_DIR/$6" log="$7"
  shift 7

  local catalog=null
  local -a cmd=(env RAYON_NUM_THREADS="$threads" "$@"
    --fixture "$fx" --expected-output "$fx/expected_output.bin")
  if [[ "$iter_tag" == plan ]]; then
    IDLE_BEFORE=null
    IDLE_AFTER=null
    RUN_OUT="$("${cmd[@]}")"
  else
    run_gated "${cmd[@]}"
  fi

  # The planner of nullstar's Akita backend prints diagnostics to stdout, so the result row is the
  # last line. Both keys look the catalog up: two hits mean that this process planned nothing.
  if [[ " ${cmd[*]} " == *" --pcs akita "* ]]; then
    if [[ "$(grep -c 'catalog_cache=hit' <<< "$RUN_OUT" || true)" -ge 2 ]]; then
      catalog='"hit"'
    else
      catalog='"planned"'
    fi
  fi

  # Runners print a row only after their own verifier has accepted the proof.
  tail -n 1 <<< "$RUN_OUT" | jq -c \
    --arg exp "$exp_id" \
    --arg cond "$cond" \
    --arg iter "$iter_tag" \
    --argjson n "$n" \
    --argjson threads "$threads" \
    --argjson before "$IDLE_BEFORE" \
    --argjson after "$IDLE_AFTER" \
    --argjson catalog "$catalog" \
    '. + {experiment: $exp, condition: $cond, iteration: $iter, order_count: $n,
          threads: $threads, native_parity: .outputs_match_native, verified: true,
          host_idle_before_pct: $before, host_idle_after_pct: $after}
       + (if $catalog == null then {} else {catalog_cache: $catalog} end)' >> "$log"
}

JOLT_AKITA=("$BASE_TARGET_DIR/jolt-akita/release/jolt-akita-runner")
NULLSTAR=("$BASE_TARGET_DIR/nullstar/release/nullstar-runner" --mode full)

# Run one headline stack.
# Usage: run_stack <experiment> <condition> <stack> <iteration> <threads> <orders> <log> [flags...]
run_stack() {
  local exp_id="$1" cond="$2" stack="$3" iter_tag="$4" threads="$5" n="$6" log="$7"
  shift 7

  local scratch="$SCRATCH_ROOT/${exp_id}_${cond}_${iter_tag}_$$"
  local -a cmd
  case "$stack" in
    jolt-dory)
      cmd=("$BASE_TARGET_DIR/jolt/release/jolt-runner" --guest "$GUESTS/clob_slab")
      ;;
    jolt-akita)
      cmd=("${JOLT_AKITA[@]}" --guest "$GUESTS/clob_slab")
      ;;
    nullstar-akita-inline|nullstar-whir-inline)
      cmd=("${NULLSTAR[@]}" --guest "$GUESTS/clob_slab" --keccak-module none)
      ;;
    nullstar-akita-checked|nullstar-whir-checked)
      cmd=("${NULLSTAR[@]}" --guest "$GUESTS/clob_slab_keccak_advice"
        --keccak-module checked-stores)
      ;;
    binary-jolt-whir)
      cmd=("$BASE_TARGET_DIR/binary-jolt/release/binary-jolt-runner"
        --guest "$GUESTS/clob_slab_bj" --config rv64i_xkeccak)
      ;;
    *)
      echo "error: unknown stack '$stack'" >&2
      exit 1
      ;;
  esac
  case "$stack" in
    nullstar-akita-*) cmd+=(--pcs akita --scratch "$scratch") ;;
    nullstar-whir-*) cmd+=(--pcs whir-quarter --scratch "$scratch") ;;
  esac
  run_one "$exp_id" "$cond" "$iter_tag" "$threads" "$n" "balanced-${n}" "$log" "${cmd[@]}" "$@"
  rm -rf "$scratch"
}

log_of() {
  case "$1" in
    jolt-akita) echo "$JOLT_AKITA_JSONL" ;;
    nullstar-akita-*) echo "$NULLSTAR_AKITA_JSONL" ;;
    *) echo "$MATCHED_JSONL" ;;
  esac
}

STACKS=(jolt-dory jolt-akita nullstar-akita-inline nullstar-akita-checked
  nullstar-whir-inline nullstar-whir-checked binary-jolt-whir)

# Plan the 5 distinct nullstar Akita catalogs, side by side because nothing is measured yet. These
# rows carry the full key derivation cost under that contention and never enter a median.
if selected plan; then
  echo "==> [plan] 5 nullstar Akita catalogs in parallel, up to 40 s" >&2
  PLANS=("nullstar-akita-inline 64" "nullstar-akita-inline 256" "nullstar-akita-inline 1024"
    "nullstar-akita-checked 256" "nullstar-akita-checked 1024")
  plan_pids=()
  for i in "${!PLANS[@]}"; do
    read -r stack n <<< "${PLANS[$i]}"
    run_stack "headline_N${n}" "$stack" "$stack" plan 32 "$n" "$SCRATCH_ROOT/plan-$i.jsonl" &
    plan_pids+=("$!")
  done
  for pid in "${plan_pids[@]}"; do
    wait "$pid"
  done
  for i in "${!PLANS[@]}"; do
    cat "$SCRATCH_ROOT/plan-$i.jsonl" >> "$NULLSTAR_AKITA_JSONL"
    rm "$SCRATCH_ROOT/plan-$i.jsonl"
  done
fi

# Every stack at each order count on 32 threads, alternating stacks inside every iteration.
if selected headline-t32; then
  for n in 64 256 1024; do
    for iter in "${ITERATIONS[@]}"; do
      echo "==> [headline_N${n}] $iter: ${#STACKS[@]} alternating fresh processes, T=32" >&2
      for stack in "${STACKS[@]}"; do
        run_stack "headline_N${n}" "$stack" "$stack" "$iter" 32 "$n" "$(log_of "$stack")"
      done
    done
  done
fi

# The largest batch again on 16 threads.
if selected headline-t16; then
  for iter in "${ITERATIONS[@]}"; do
    echo "==> [headline_N1024_T16] $iter: ${#STACKS[@]} alternating fresh processes, T=16" >&2
    for stack in "${STACKS[@]}"; do
      run_stack headline_N1024_T16 "$stack" "$stack" "$iter" 16 1024 "$T16_JSONL"
    done
  done
fi

# Thread scaling and hash comparison of jolt Akita.
if selected jolt-akita; then
  for iter in "${ITERATIONS[@]}"; do
    echo "==> [akita_threads_N256, akita_hash_N256] $iter: 6 alternating fresh processes" >&2
    for t in 16 24 32; do
      run_one akita_threads_N256 "T=${t}" "$iter" "$t" 256 balanced-256 "$JOLT_AKITA_JSONL" \
        "${JOLT_AKITA[@]}" --guest "$GUESTS/clob_slab"
    done
    run_one akita_hash_N256 keccak256_inline "$iter" 32 256 balanced-256 \
      "$JOLT_AKITA_JSONL" "${JOLT_AKITA[@]}" --guest "$GUESTS/clob_slab"
    for h in sha256 blake3; do
      run_one akita_hash_N256 "${h}_inline" "$iter" 32 256 "balanced-256-${h}" \
        "$JOLT_AKITA_JSONL" "${JOLT_AKITA[@]}" --guest "$GUESTS/clob_slab_${h}"
    done
  done
fi

# Thread scaling of nullstar Akita.
if selected nullstar-threads; then
  for iter in "${ITERATIONS[@]}"; do
    echo "==> [nullstar_akita_threads_N256] $iter: 3 alternating fresh processes" >&2
    for t in 16 24 32; do
      run_stack nullstar_akita_threads_N256 "T=${t}" nullstar-akita-checked "$iter" "$t" 256 \
        "$NULLSTAR_AKITA_JSONL"
    done
  done
fi

# Tamper controls of both Akita stacks, plus the public-verifier refusal of nullstar.
if selected negatives; then
  run_stack negatives jolt-akita jolt-akita check 32 64 "$NEGATIVES_JSONL" --run-negatives
  run_stack negatives nullstar-akita-checked nullstar-akita-checked check 32 64 \
    "$NEGATIVES_JSONL" --run-negatives --check-public-refusal
fi

echo "==> $REPEATED processes were repeated because of other host load" >&2
echo "==> Checking every row..." >&2
for log in "$JOLT_AKITA_JSONL" "$NULLSTAR_AKITA_JSONL" "$MATCHED_JSONL" "$T16_JSONL" \
  "$NEGATIVES_JSONL"; do
  if [[ ! -s "$log" ]]; then
    rm "$log" # none of the selected blocks writes to it
    continue
  fi
  jq -e -s 'all(.[]; .verified == true and .native_parity == true
    and (.iteration != "check" or .negatives_all_passed == true))' "$log" >/dev/null || {
    echo "error: $log has an unverified row or a failed control" >&2
    exit 1
  }
  echo "$log: $(wc -l < "$log" | tr -d ' ') rows" >&2
done
