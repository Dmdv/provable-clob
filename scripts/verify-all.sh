#!/usr/bin/env bash
# Single-command verification harness for provable-clob.
#
# Scope note: LayerZero-Labs/nullstar and a16z/binary-jolt are experimental research
# prototypes and are NOT zero-knowledge (a16z/jolt is benchmarked in its default non-ZK
# configuration). All checks and fixtures in this repository are synthetic and public.
#
# Usage:
#   ./scripts/verify-all.sh [--offline] [--with-provers] [--skip-guests]
#
# Modes:
#   --offline       CI-safe checks without upstream prover checkouts under third_party/ (fmt,
#                   clippy, workspace tests, dual-build byte-for-byte guest ELF reproducibility
#                   and parity with scripts/guest-elf-manifest.tsv). Cargo may still fetch
#                   locked registry and git dependencies that are not cached yet.
#   --with-provers  Also run unit tests and clippy (-D warnings) for all 4 prover runners
#                   (jolt-runner, jolt-akita-runner, binary-jolt-runner, nullstar-runner) using
#                   pinned local clones under third_party/. Fails closed if any clone is absent.
#   --skip-guests   Skip dual-build RV64IMAC / RV64I guest ELF reproducibility checks.
#
# Default (no --offline / --with-provers): runs all offline checks, and automatically runs
# per-runner prover tests if all 3 pinned upstream clones exist under third_party/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN="${VERIFY_TOOLCHAIN:-1.101.0}"
NULLSTAR_TOOLCHAIN="${NULLSTAR_TOOLCHAIN:-1.95.0}"
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"

OFFLINE=0
WITH_PROVERS=0
SKIP_GUESTS=0

usage() {
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline)
      OFFLINE=1
      shift
      ;;
    --with-provers)
      WITH_PROVERS=1
      shift
      ;;
    --skip-guests)
      SKIP_GUESTS=1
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

if [[ "$OFFLINE" -eq 1 && "$WITH_PROVERS" -eq 1 ]]; then
  echo "error: --offline cannot be combined with --with-provers" >&2
  exit 2
fi

abs_dir() {
  local dir="$1"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

BASE_TARGET_DIR="$(abs_dir "$BASE_TARGET_DIR")"

TMP_ROOT=""
cleanup() {
  if [[ -n "$TMP_ROOT" && -d "$TMP_ROOT" ]]; then
    rm -rf "$TMP_ROOT"
  fi
}
trap cleanup EXIT

make_tmp_root() {
  if [[ -z "$TMP_ROOT" ]]; then
    local parent
    parent="$(abs_dir "${RUNNER_TEMP:-$BASE_TARGET_DIR}")"
    TMP_ROOT="$(mktemp -d "$parent/verify-all.XXXXXX")"
  fi
}

echo "==> [1/5] Checking Rust formatting (workspace + RV64IMAC & RV64I guests + prover runners)"
(
  cd "$REPO_ROOT"
  RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo fmt --all -- --check
  (cd guests/clob-guest && RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo fmt -- --check)
  (cd guests/clob-binary-jolt-guest && RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo fmt -- --check)
  rustup run "$TOOLCHAIN" rustfmt --edition 2021 --check \
    prover/jolt-runner/src/main.rs \
    prover/jolt-akita-runner/src/main.rs \
    prover/binary-jolt-runner/src/main.rs \
    prover/nullstar-runner/src/main.rs
)

echo "==> [2/5] Running Clippy (-D warnings, default & all-features)"
(
  cd "$REPO_ROOT"
  CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
    cargo clippy --locked --workspace --all-targets -- -D warnings
  CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
)

echo "==> [3/5] Running native & independent reference differential tests (default & all-features)"
(
  cd "$REPO_ROOT"
  CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
    cargo test --locked --workspace -- --nocapture
  CARGO_TARGET_DIR="$BASE_TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
    cargo test --locked --workspace --all-features -- --nocapture
)

if [[ "$SKIP_GUESTS" -eq 0 ]]; then
  echo "==> [4/5] Verifying byte-for-byte RV64IMAC (10 ELFs) & RV64I+Xkeccak (2 ELFs) guest build reproducibility"
  make_tmp_root
  (
    cd "$REPO_ROOT"
    GUEST_TOOLCHAIN="$TOOLCHAIN" CARGO_TARGET_DIR="$TMP_ROOT/guest-target-1" \
      ./scripts/build-guests.sh "$TMP_ROOT/guest-out-1"
    GUEST_TOOLCHAIN="$TOOLCHAIN" CARGO_TARGET_DIR="$TMP_ROOT/guest-target-2" \
      ./scripts/build-guests.sh "$TMP_ROOT/guest-out-2"
    echo "=== RV64IMAC ELF Manifest ==="
    cat "$TMP_ROOT/guest-out-1/MANIFEST.tsv"
    diff -u "$TMP_ROOT/guest-out-1/MANIFEST.tsv" "$TMP_ROOT/guest-out-2/MANIFEST.tsv"

    GUEST_TOOLCHAIN="$TOOLCHAIN" CARGO_TARGET_DIR="$TMP_ROOT/bj-guest-target-1" \
      ./scripts/build-binary-jolt-guest.sh "$TMP_ROOT/bj-guest-out-1"
    GUEST_TOOLCHAIN="$TOOLCHAIN" CARGO_TARGET_DIR="$TMP_ROOT/bj-guest-target-2" \
      ./scripts/build-binary-jolt-guest.sh "$TMP_ROOT/bj-guest-out-2"
    echo "=== RV64I+Xkeccak ELF Manifest ==="
    cat "$TMP_ROOT/bj-guest-out-1/MANIFEST-binary-jolt.tsv"
    diff -u "$TMP_ROOT/bj-guest-out-1/MANIFEST-binary-jolt.tsv" \
      "$TMP_ROOT/bj-guest-out-2/MANIFEST-binary-jolt.tsv"

    # The same tracked digests must come out of every host OS, architecture and checkout path.
    cat "$TMP_ROOT/guest-out-1/MANIFEST.tsv" "$TMP_ROOT/bj-guest-out-1/MANIFEST-binary-jolt.tsv" \
      > "$TMP_ROOT/guest-elf-manifest.tsv"
    if ! diff -u scripts/guest-elf-manifest.tsv "$TMP_ROOT/guest-elf-manifest.tsv"; then
      echo "error: rebuilt guest ELFs differ from scripts/guest-elf-manifest.tsv (recorded with rustc 1.101.0, built with $TOOLCHAIN)" >&2
      exit 1
    fi
    echo "All 12 guest ELFs match scripts/guest-elf-manifest.tsv"
  )
else
  echo "==> [4/5] Skipping guest ELF reproducibility checks (--skip-guests)"
fi

UPSTREAM_DIR="$REPO_ROOT/third_party"
PROVERS_AVAILABLE=0
if [[ -d "$UPSTREAM_DIR/jolt/.git" && -d "$UPSTREAM_DIR/binary-jolt/.git" && -d "$UPSTREAM_DIR/nullstar/.git" ]]; then
  PROVERS_AVAILABLE=1
fi

RUN_PROVERS=0
if [[ "$OFFLINE" -eq 1 ]]; then
  RUN_PROVERS=0
elif [[ "$WITH_PROVERS" -eq 1 ]]; then
  if [[ "$PROVERS_AVAILABLE" -ne 1 ]]; then
    echo "error: --with-provers requires pinned local clones under third_party/{jolt,binary-jolt,nullstar} (run ./scripts/setup-provers.sh)" >&2
    exit 1
  fi
  RUN_PROVERS=1
elif [[ "$PROVERS_AVAILABLE" -eq 1 ]]; then
  RUN_PROVERS=1
fi

if [[ "$RUN_PROVERS" -eq 1 ]]; then
  echo "==> [5/5] Running per-runner unit tests & Clippy (-D warnings) across all 4 prover runners"
  (
    cd "$REPO_ROOT/prover/jolt-runner"
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/jolt" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo test --release --locked -- --nocapture
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/jolt" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo clippy --release --locked --all-targets --no-deps -- -D warnings
  )
  (
    cd "$REPO_ROOT/prover/jolt-akita-runner"
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/jolt-akita" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo test --release --locked -- --nocapture
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/jolt-akita" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo clippy --release --locked --all-targets --no-deps -- -D warnings
  )
  (
    cd "$REPO_ROOT/prover/binary-jolt-runner"
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/binary-jolt" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo test --release --locked -- --nocapture
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/binary-jolt" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$TOOLCHAIN" cargo clippy --release --locked --all-targets --no-deps -- -D warnings
  )
  (
    cd "$REPO_ROOT/prover/nullstar-runner"
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/nullstar" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$NULLSTAR_TOOLCHAIN" cargo test --release --locked -- --nocapture
    CARGO_TARGET_DIR="$BASE_TARGET_DIR/nullstar" RUSTFLAGS="-C target-cpu=native" \
      RUSTUP_TOOLCHAIN="$NULLSTAR_TOOLCHAIN" cargo clippy --release --locked --all-targets --no-deps -- -D warnings
  )
else
  echo "==> [5/5] Prover runner checks skipped (offline mode or pinned third_party/ clones absent)"
fi

echo "==> verify-all.sh PASSED"
