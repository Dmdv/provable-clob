#!/usr/bin/env bash
# Campaign D: authenticated warm books against cold ones, and the guest compiler ablation.
#
#   jolt Dory | jolt Akita | nullstar Akita | nullstar WHIR | binary-jolt WHIR
#
# Scope note: Uses 100% synthetic, deterministic, public fixtures only. None of the measured
# configurations is zero-knowledge.
#
# Usage:
#   ./scripts/run-campaign-d.sh [--samples N] [--min-idle PCT] [--blocks LIST] [--output-dir DIR]
#                               [--resume]
#
#   --samples N        Measured fresh processes per condition, after 1 warmup (default: 3)
#   --min-idle PCT     Accept a process only if the host CPU was at least PCT% idle right before and
#                      right after it: wait for that before starting, and repeat the process if other
#                      load arrived meanwhile (default: 0, accept everything). Gives up after 5
#                      repeats of one process, or 30 minutes of waiting for it.
#   --blocks LIST      Comma-separated subset, run in this order (default: all):
#                        rom-ablation    ROM shape and executed steps of guest builds A-D (counts only)
#                        restore-cost    steps of an empty batch on restored books (counts only)
#                        plan            nullstar Akita schedule catalogs, needed once per DIR
#                        ablation-prove  guest builds A-D on 4 stacks, N = 1024 cold and warm, T = 16
#                        warm-vs-cold    all stacks, cold and warm, N in {256, 1024}, T in {16, 32}
#                        chain           both proofs of a 2-batch chain on 3 stacks, T = 16
#                        negatives       tamper controls on a warm input, every runner
#   --output-dir DIR   Default: bench-out/campaign-d
#   --resume           Continue an interrupted run in DIR with the same options: keep its rows and
#                      catalogs, skip finished blocks, and run only the processes without a row
#
# Guest builds:
#   A  rustc 1.99.1  -Copt-level=3
#   B  rustc 1.101.0 -Copt-level=3
#   C  rustc 1.101.0 -Copt-level=3 with the opt-size-cold feature (#[optimize(size)] on cold code)
#   D  rustc 1.101.0 -Copt-level=s
#
# rom-ablation needs rustc 1.99.1 with the guest target and rust-src, and llvm-objdump (on PATH or in
# LLVM_OBJDUMP). Writes campaign-d-{rom-ablation,restore-cost,ablation-prove,warm-vs-cold,chain,
# negatives}.jsonl to DIR. Without --resume it replaces earlier ones, so give a partial run its own
# DIR.
set -euo pipefail

usage() {
  sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'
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
ALL_BLOCKS="rom-ablation,restore-cost,plan,ablation-prove,warm-vs-cold,chain,negatives"
BLOCKS="$ALL_BLOCKS"
OUT_DIR="$REPO_ROOT/bench-out/campaign-d"
RESUME=0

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
    --resume)
      RESUME=1
      shift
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
# Whether a block still has to run. A finished block leaves a marker for --resume.
selected() {
  [[ ",$BLOCKS," == *",$1,"* && ! -e "$DONE_DIR/$1" ]]
}
finish() {
  touch "$DONE_DIR/$1"
}

TOOLCHAIN="${VERIFY_TOOLCHAIN:-1.101.0}"
NULLSTAR_TOOLCHAIN="${NULLSTAR_TOOLCHAIN:-1.95.0}"
BASE_TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}")"
CLOB_CLI="$BASE_TARGET_DIR/release/clob-cli"
GUESTS="$BASE_TARGET_DIR/guest-artifacts"
ABLATION="$BASE_TARGET_DIR/guest-ablation"
OUT_ROOT="$(abs_dir "$OUT_DIR")"
FIX_DIR="$OUT_ROOT/fixtures"
SCRATCH_ROOT="$OUT_ROOT/scratch"
DONE_DIR="$OUT_ROOT/finished-blocks"
ROM_JSONL="$OUT_ROOT/campaign-d-rom-ablation.jsonl"
RESTORE_JSONL="$OUT_ROOT/campaign-d-restore-cost.jsonl"
ABLATION_JSONL="$OUT_ROOT/campaign-d-ablation-prove.jsonl"
WARM_JSONL="$OUT_ROOT/campaign-d-warm-vs-cold.jsonl"
CHAIN_JSONL="$OUT_ROOT/campaign-d-chain.jsonl"
NEGATIVES_JSONL="$OUT_ROOT/campaign-d-negatives.jsonl"
LOGS=("$ROM_JSONL" "$RESTORE_JSONL" "$ABLATION_JSONL" "$WARM_JSONL" "$CHAIN_JSONL" "$NEGATIVES_JSONL")

if [[ "$RESUME" -eq 0 ]]; then
  rm -rf "$DONE_DIR"
fi
mkdir -p "$DONE_DIR"

"$REPO_ROOT/scripts/check-guest-elfs.sh" "$GUESTS" clob_slab clob_slab_keccak_advice clob_slab_bj \
  clob_slab_warm clob_slab_warm_keccak_advice clob_slab_warm_bj
for checkout in jolt nullstar binary-jolt; do
  if [ ! -d "$REPO_ROOT/third_party/$checkout" ]; then
    echo "error: missing third_party/$checkout (run ./scripts/setup-provers.sh)" >&2
    exit 1
  fi
done
if selected rom-ablation; then
  OBJDUMP="${LLVM_OBJDUMP:-$(command -v llvm-objdump || true)}"
  if [[ -z "$OBJDUMP" ]]; then
    echo "error: rom-ablation needs llvm-objdump on PATH or in LLVM_OBJDUMP" >&2
    exit 1
  fi
fi

# nullstar plans its Akita schedule in every process, for up to 40 s, unless this cache holds it. The
# loaded catalog must still match the row digest pinned upstream, and proofs are byte-identical.
export BINARY_SOURCE_CATALOG_CACHE="$OUT_ROOT/akita-catalogs"
unset MAGNETAR_AKITA_SETUP_DIR
if selected plan; then
  rm -rf "$BINARY_SOURCE_CATALOG_CACHE"
fi
mkdir -p "$FIX_DIR" "$SCRATCH_ROOT" "$BINARY_SOURCE_CATALOG_CACHE"
for log in "${LOGS[@]}"; do
  if [[ "$RESUME" -eq 0 ]]; then : > "$log"; else touch "$log"; fi
done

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

# Guest builds of the compiler ablation, side by side in separate target directories.
CONFIGS=(A B C D)
build_config() {
  local config="$1" toolchain="$2" opt_level="$3" features="$4"
  (
    export GUEST_TOOLCHAIN="$toolchain" GUEST_OPT_LEVEL="$opt_level" \
      GUEST_EXTRA_FEATURES="$features" CARGO_TARGET_DIR="$ABLATION/target-$config"
    "$REPO_ROOT/scripts/build-guests.sh" "$ABLATION/$config"
    "$REPO_ROOT/scripts/build-binary-jolt-guest.sh" "$ABLATION/$config"
  ) > "$ABLATION/build-$config.log" 2>&1 || {
    echo "error: guest build $config failed, see $ABLATION/build-$config.log" >&2
    return 1
  }
  jq -nc --arg toolchain "$toolchain" --arg opt "$opt_level" --arg features "$features" \
    '{guest_toolchain: $toolchain, guest_opt_level: $opt, guest_extra_features: $features}' \
    > "$ABLATION/$config.json"
}
if selected rom-ablation || selected ablation-prove; then
  echo "==> Building the guests in configurations A, B, C and D..." >&2
  mkdir -p "$ABLATION"
  pids=()
  build_config A 1.99.1 3 "" & pids+=("$!")
  build_config B 1.101.0 3 "" & pids+=("$!")
  build_config C 1.101.0 3 opt-size-cold & pids+=("$!")
  build_config D 1.101.0 s "" & pids+=("$!")
  for pid in "${pids[@]}"; do
    wait "$pid"
  done
  # B is the tracked build, so its ELFs have to be the ones in the manifest.
  "$REPO_ROOT/scripts/check-guest-elfs.sh" "$ABLATION/B" clob_slab clob_btreemap \
    clob_slab_keccak_advice clob_slab_bj clob_slab_warm clob_slab_warm_keccak_advice \
    clob_slab_warm_bj
fi

echo "==> Generating synthetic deterministic fixtures..." >&2
for n in 0 256 1024; do
  "$CLOB_CLI" generate --workload balanced --orders "$n" --out "$FIX_DIR/cold-${n}" >/dev/null
done
# warm-N/batch1 continues the book that 256 balanced orders leave behind.
for n in 64 256 1024; do
  "$CLOB_CLI" generate-chain --workload balanced --warmup-orders 256 --orders "$n" \
    --out "$FIX_DIR/warm-${n}" > "$FIX_DIR/warm-${n}.json"
done
# Books of growing depth, continued by an empty batch.
RESTORE_BOOKS=("balanced 256" "balanced 1024" "resting 256" "resting 1024")
for book in "${RESTORE_BOOKS[@]}"; do
  read -r workload m <<< "$book"
  "$CLOB_CLI" generate-chain --workload "$workload" --warmup-orders "$m" --orders 0 \
    --out "$FIX_DIR/restore-${workload}-${m}" >/dev/null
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

# Sets CMD to the runner call of one stack on the stateless or the warm guest in <artifacts-dir>.
# Usage: stack_cmd <stack> <cold|warm> <artifacts-dir>
stack_cmd() {
  local stack="$1" suffix="" guests="$3"
  if [[ "$2" == warm ]]; then suffix=_warm; fi
  case "$stack" in
    jolt-dory)
      CMD=("$BASE_TARGET_DIR/jolt/release/jolt-runner" --guest "$guests/clob_slab${suffix}")
      ;;
    jolt-akita)
      CMD=("$BASE_TARGET_DIR/jolt-akita/release/jolt-akita-runner"
        --guest "$guests/clob_slab${suffix}")
      ;;
    nullstar-*-inline)
      CMD=("$BASE_TARGET_DIR/nullstar/release/nullstar-runner" --mode full
        --guest "$guests/clob_slab${suffix}" --keccak-module none)
      ;;
    nullstar-*-checked)
      CMD=("$BASE_TARGET_DIR/nullstar/release/nullstar-runner" --mode full
        --guest "$guests/clob_slab${suffix}_keccak_advice" --keccak-module checked-stores)
      ;;
    binary-jolt-whir)
      CMD=("$BASE_TARGET_DIR/binary-jolt/release/binary-jolt-runner"
        --guest "$guests/clob_slab${suffix}_bj" --config rv64i_xkeccak)
      ;;
    *)
      echo "error: unknown stack '$stack'" >&2
      exit 1
      ;;
  esac
  case "$stack" in
    nullstar-akita-*) CMD+=(--pcs akita) ;;
    nullstar-whir-*) CMD+=(--pcs whir-quarter) ;;
  esac
}

# Runs one fresh process and appends its annotated JSON line to <log>. <labels> is a JSON object
# with the fields that identify the condition.
# Usage: run_one <experiment> <condition> <iteration> <threads> <fixture> <labels> <log> [flags...]
run_one() {
  local exp_id="$1" cond="$2" iter_tag="$3" threads="$4" fixture="$5" labels="$6" log="$7"
  local fx="$FIX_DIR/$fixture"
  shift 7
  if [[ "$RESUME" -eq 1 ]] && jq -e -s --arg exp "$exp_id" --arg cond "$cond" --arg iter "$iter_tag" \
    'any(.[]; .experiment == $exp and .condition == $cond and .iteration == $iter)' "$log" \
    >/dev/null; then
    return
  fi

  local scratch="$SCRATCH_ROOT/${exp_id}_${cond//[:\/]/_}_${iter_tag}_$$"
  local catalog=null
  local -a cmd=(env RAYON_NUM_THREADS="$threads" "${CMD[@]}" "$@"
    --fixture "$fx" --expected-output "$fx/expected_output.bin")
  if [[ "${CMD[0]}" == */nullstar-runner ]]; then
    cmd+=(--scratch "$scratch")
  fi
  if [[ "$iter_tag" == plan ]]; then
    IDLE_BEFORE=null
    IDLE_AFTER=null
    RUN_OUT="$("${cmd[@]}")"
  else
    run_gated "${cmd[@]}"
  fi
  rm -rf "$scratch"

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
    --arg fixture "$fixture" \
    --argjson threads "$threads" \
    --argjson labels "$labels" \
    --argjson before "$IDLE_BEFORE" \
    --argjson after "$IDLE_AFTER" \
    --argjson catalog "$catalog" \
    '. + {experiment: $exp, condition: $cond, iteration: $iter, threads: $threads, fixture: $fixture,
          native_parity: .outputs_match_native, verified: true,
          host_idle_before_pct: $before, host_idle_after_pct: $after}
       + $labels
       + (if $catalog == null then {} else {catalog_cache: $catalog} end)' >> "$log"
}

# Executes one guest without proving and appends its counts to <log>.
# Usage: count_steps <artifacts-dir> <guest> <fixture> <labels> <log>
count_steps() {
  local guests="$1" guest="$2" fx="$FIX_DIR/$3" labels="$4" log="$5"
  local scratch="$SCRATCH_ROOT/count_$$" module=none
  local -a cmd
  if [[ "$guest" == *_bj ]]; then
    cmd=("$BASE_TARGET_DIR/binary-jolt/release/binary-jolt-runner")
  else
    if [[ "$guest" == *_keccak_advice ]]; then module=checked-stores; fi
    cmd=("$BASE_TARGET_DIR/nullstar/release/nullstar-runner" --mode auto
      --keccak-module "$module" --scratch "$scratch")
  fi
  "${cmd[@]}" --trace-only --guest "$guests/$guest" --fixture "$fx" \
    --expected-output "$fx/expected_output.bin" | tail -n 1 | jq -c \
    --argjson labels "$labels" \
    '$labels + {guest, input_kind, resting_before, elf_len, elf_sha256, image_size, program_mode,
        r_pool, j_g, w_f, guest_steps, active_rows, padded_rows, n, ell, mul, div_rem,
        native_parity: .outputs_match_native}
     | with_entries(select(.value != null))' >> "$log"
  rm -rf "$scratch"
}

# Counts of the four guest builds. `static_rv64m` counts M-extension opcodes that are present in
# .text, whether they are reachable or not; `mul` and `div_rem` count executed ones.
if selected rom-ablation; then
  echo "==> [rom-ablation] 4 builds x 7 guests x 2 fixtures" >&2
  : > "$ROM_JSONL"
  for config in "${CONFIGS[@]}"; do
    for guest in clob_slab clob_btreemap clob_slab_keccak_advice clob_slab_bj \
      clob_slab_warm clob_slab_warm_keccak_advice clob_slab_warm_bj; do
      elf="$ABLATION/$config/$guest/program.elf"
      text_hex="$("$OBJDUMP" -h "$elf" | awk '$2 == ".text" { print $3 }')"
      static_m="$("$OBJDUMP" -d "$elf" | awk '$3 ~ /^(mul|div|rem)/' | wc -l | tr -d ' ')"
      for n in 256 1024; do
        fixture="cold-$n"
        if [[ "$guest" == *_warm* ]]; then fixture="warm-$n/batch1"; fi
        count_steps "$ABLATION/$config" "$guest" "$fixture" \
          "$(jq -c --arg config "$config" --argjson n "$n" --argjson text "$((16#$text_hex))" \
            --argjson m "$static_m" --arg fixture "$fixture" \
            '{guest_config: $config} + . + {order_count: $n, fixture: $fixture,
              text_bytes: $text, static_rv64m: $m}' "$ABLATION/$config.json")" "$ROM_JSONL"
      done
    done
  done
  finish rom-ablation
fi

# What authenticating, loading and re-committing a book costs: an empty batch on an empty book, then
# on restored books of growing depth.
if selected restore-cost; then
  echo "==> [restore-cost] 3 guests x $((1 + ${#RESTORE_BOOKS[@]})) books" >&2
  : > "$RESTORE_JSONL"
  for suffix in "" _keccak_advice _bj; do
    count_steps "$GUESTS" "clob_slab${suffix}" cold-0 '{"book": "empty"}' "$RESTORE_JSONL"
    for book in "${RESTORE_BOOKS[@]}"; do
      read -r workload m <<< "$book"
      count_steps "$GUESTS" "clob_slab_warm${suffix}" "restore-${workload}-${m}/batch1" \
        "{\"book\": \"${workload}-${m}\"}" "$RESTORE_JSONL"
    done
  done
  finish restore-cost
fi

# Plan one catalog per committed size, side by side because nothing is measured yet. The planner
# writes its cache file in place, so no two of these may share a size. These rows never enter a
# median.
if selected plan; then
  echo "==> [plan] 5 nullstar Akita catalogs in parallel, up to 40 s" >&2
  PLANS=("checked warm warm-64/batch1" "checked cold cold-256" "inline cold cold-256"
    "checked cold cold-1024" "inline cold cold-1024")
  plan_pids=()
  plan_indices=()
  for i in "${!PLANS[@]}"; do
    read -r keccak book fixture <<< "${PLANS[$i]}"
    plan_cond="nullstar-akita-$keccak:$fixture"
    if [[ "$RESUME" -eq 1 ]] && jq -e -s --arg cond "$plan_cond" \
      'any(.[]; .experiment == "plan" and .condition == $cond and .iteration == "plan")' \
      "$WARM_JSONL" >/dev/null; then
      continue
    fi
    stack_cmd "nullstar-akita-$keccak" "$book" "$GUESTS"
    run_one plan "$plan_cond" plan 32 "$fixture" '{}' \
      "$SCRATCH_ROOT/plan-$i.jsonl" &
    plan_pids+=("$!")
    plan_indices+=("$i")
  done
  for pid in ${plan_pids[@]+"${plan_pids[@]}"}; do
    wait "$pid"
  done
  for i in ${plan_indices[@]+"${plan_indices[@]}"}; do
    read -r keccak _ fixture <<< "${PLANS[$i]}"
    plan_cond="nullstar-akita-$keccak:$fixture"
    if ! jq -e -s --arg cond "$plan_cond" \
      'any(.[]; .experiment == "plan" and .condition == $cond and .iteration == "plan")' \
      "$WARM_JSONL" >/dev/null; then
      cat "$SCRATCH_ROOT/plan-$i.jsonl" >> "$WARM_JSONL"
    fi
    rm -f "$SCRATCH_ROOT/plan-$i.jsonl"
  done
  finish plan
fi

# The four guest builds under the same runner binaries, alternating builds inside every iteration.
if selected ablation-prove; then
  for iter in "${ITERATIONS[@]}"; do
    echo "==> [ablation-prove] $iter: 32 alternating fresh processes, T=16" >&2
    for stack in jolt-akita nullstar-whir-checked nullstar-akita-checked binary-jolt-whir; do
      for book in cold warm; do
        fixture=cold-1024
        if [[ "$book" == warm ]]; then fixture=warm-1024/batch1; fi
        for config in "${CONFIGS[@]}"; do
          stack_cmd "$stack" "$book" "$ABLATION/$config"
          run_one "ablation_${book}_N1024_T16" "$stack:$config" "$iter" 16 "$fixture" \
            "$(jq -c --arg stack "$stack" --arg book "$book" --arg config "$config" \
              '{stack: $stack, book: $book, order_count: 1024, guest_config: $config} + .' \
              "$ABLATION/$config.json")" "$ABLATION_JSONL"
        done
      done
    done
  done
  finish ablation-prove
fi

# Every stack on the tracked guests, each cold process next to its warm counterpart.
STACKS=(jolt-dory jolt-akita nullstar-akita-inline nullstar-akita-checked
  nullstar-whir-inline nullstar-whir-checked binary-jolt-whir)
if selected warm-vs-cold; then
  for threads in 16 32; do
    for n in 256 1024; do
      for iter in "${ITERATIONS[@]}"; do
        echo "==> [warm_vs_cold_N${n}_T${threads}] $iter: $((2 * ${#STACKS[@]})) processes" >&2
        for stack in "${STACKS[@]}"; do
          for book in cold warm; do
            fixture="cold-$n"
            if [[ "$book" == warm ]]; then fixture="warm-$n/batch1"; fi
            stack_cmd "$stack" "$book" "$GUESTS"
            run_one "warm_vs_cold_N${n}_T${threads}" "$stack:$book" "$iter" "$threads" "$fixture" \
              "{\"stack\": \"$stack\", \"book\": \"$book\", \"order_count\": $n}" "$WARM_JSONL"
          done
        done
      done
    done
  done
  finish warm-vs-cold
fi

# Batch 0 (256 orders, cold) and batch 1 (1,024 orders, warm) of one chain, proved back to back.
if selected chain; then
  for iter in "${ITERATIONS[@]}"; do
    echo "==> [chain_T16] $iter: 3 stacks x 2 proofs" >&2
    for stack in jolt-akita nullstar-akita-checked binary-jolt-whir; do
      stack_cmd "$stack" cold "$GUESTS"
      run_one chain_T16 "$stack:batch0" "$iter" 16 warm-1024/batch0 \
        "{\"stack\": \"$stack\", \"batch\": 0, \"order_count\": 256}" "$CHAIN_JSONL"
      stack_cmd "$stack" warm "$GUESTS"
      run_one chain_T16 "$stack:batch1" "$iter" 16 warm-1024/batch1 \
        "{\"stack\": \"$stack\", \"batch\": 1, \"order_count\": 1024}" "$CHAIN_JSONL"
    done
  done
  finish chain
fi

# The verifier controls plus both pre-state controls, on a warm input.
if selected negatives; then
  echo "==> [negatives] warm tamper controls of every runner" >&2
  for stack in jolt-dory jolt-akita nullstar-akita-checked nullstar-whir-checked \
    binary-jolt-whir; do
    flags=(--run-negatives)
    if [[ "$stack" == nullstar-* ]]; then flags+=(--check-public-refusal); fi
    stack_cmd "$stack" warm "$GUESTS"
    run_one negatives "$stack" check 32 warm-64/batch1 \
      "{\"stack\": \"$stack\", \"book\": \"warm\", \"order_count\": 64}" "$NEGATIVES_JSONL" \
      "${flags[@]}"
  done
  finish negatives
fi

echo "==> $REPEATED processes were repeated because of other host load" >&2
echo "==> Checking every row..." >&2
check_rows() {
  local log="$1" what="$2" filter="$3"
  if ! jq -e -s "$filter" "$log" >/dev/null; then
    echo "error: $log: $what" >&2
    exit 1
  fi
}
if [[ -s "$CHAIN_JSONL" ]]; then
  # The link between the proofs is a comparison of their public statements.
  check_rows "$CHAIN_JSONL" "batch 1 does not continue the proven state of batch 0" \
    'group_by([.stack, .iteration]) | length > 0 and all(.[];
      length == 2 and (sort_by(.batch) | .[0].input_kind == "stateless"
        and .[1].input_kind == "warm" and .[0].state_root == .[1].prev_state_root))'
fi
if [[ -s "$NEGATIVES_JSONL" ]]; then
  check_rows "$NEGATIVES_JSONL" "a control is missing or did not pass" \
    'all(.[]; .negatives_all_passed == true and ([.negatives[] | select(.actual == "rejected")
      | .control] | contains(["tamper_snapshot_order_bit", "tamper_prev_state_root_bit"])))'
fi
for log in "${LOGS[@]}"; do
  if [[ ! -s "$log" ]]; then
    rm "$log" # none of the selected blocks writes to it
    continue
  fi
  check_rows "$log" "a row is unverified or lacks native parity" \
    'all(.[]; .native_parity == true and (.verified == true or (has("prove_ms") | not)))'
  echo "$log: $(wc -l < "$log" | tr -d ' ') rows" >&2
done
