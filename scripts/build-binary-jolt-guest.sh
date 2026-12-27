#!/usr/bin/env bash
# Reproducible SDK-free pure RV64I + Xkeccak (DecodeMode::Strict) guest ELF builder
# for a16z/binary-jolt@dc577ca4 (works identically on macOS arm64 and Linux x86_64).
#
# Usage:
#   ./scripts/build-binary-jolt-guest.sh [artifacts-dir]   (default: target/guest-artifacts)
#
# Writes <artifacts-dir>/{clob_slab_bj,clob_slab_warm_bj}/ and MANIFEST-binary-jolt.tsv next to them,
# the same layout as build-guests.sh.
set -euo pipefail

abs_dir() {
  local dir="$1"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUEST_DIR="$REPO_ROOT/guests/clob-binary-jolt-guest"
OUT_DIR="$(abs_dir "${1:-$REPO_ROOT/target/guest-artifacts}")"
# Cargo does not rebuild when RUSTC_WRAPPER changes, so its content names the build directory.
export RUSTC_WRAPPER="$REPO_ROOT/scripts/guest-rustc-wrapper.sh"
WRAPPER_ID="$(sha256_file "$RUSTC_WRAPPER" | cut -c 1-12)"
TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}/binary-jolt-guest-build-$WRAPPER_ID")"
TOOLCHAIN="${GUEST_TOOLCHAIN:-1.101.0}"
# Compiler ablation knobs; the tracked manifest is recorded with both at their defaults.
OPT_LEVEL="${GUEST_OPT_LEVEL:-3}"
EXTRA_FEATURES="${GUEST_EXTRA_FEATURES:-}"

LINKER="$GUEST_DIR/link.ld"

# Cargo hashes the absolute path of any path dependency outside the workspace root into crate IDs,
# and rustc orders generic code by those IDs, so .text would depend on the checkout directory.
# Building from a staged root that contains clob-core makes that path relative.
STAGE_DIR="$(abs_dir "$TARGET_DIR/stage")"
mkdir -p "$STAGE_DIR/crates"
ln -sfn "$REPO_ROOT/crates/clob-core" "$STAGE_DIR/crates/clob-core"
ln -sfn "$GUEST_DIR/src" "$STAGE_DIR/src"
cp "$GUEST_DIR/Cargo.lock" "$STAGE_DIR/Cargo.lock"
{
  sed 's#"\.\./\.\./crates/clob-core"#"crates/clob-core"#' "$GUEST_DIR/Cargo.toml"
  echo
  sed -n '/^\[workspace\.package\]/,$p' "$REPO_ROOT/Cargo.toml"
} > "$STAGE_DIR/Cargo.toml"

# Verify rust-src is installed for -Zbuild-std=core (rebuilds core without C/A/M/Zicsr).
RUST_SRC="$(RUSTUP_TOOLCHAIN="$TOOLCHAIN" rustc --print sysroot)/lib/rustlib/src/rust/library/core/Cargo.toml"
if [[ ! -f "$RUST_SRC" ]]; then
  echo "error: rust-src missing for toolchain $TOOLCHAIN; install with: rustup component add rust-src --toolchain $TOOLCHAIN" >&2
  exit 1
fi

# Symbols are stripped (and link.ld discards .comment) because symbol names hash the absolute
# checkout path and .comment records the host toolchain's LLD build path; neither is loaded.
# The medium code model keeps constant pools out of .text, so no $d mapping symbol is lost.
export RUSTC_BOOTSTRAP=1
export CARGO_UNSTABLE_TRIM_PATHS=true
export CARGO_PROFILE_RELEASE_TRIM_PATHS=all
export RUSTFLAGS="-C panic=abort -C opt-level=${OPT_LEVEL} -C target-feature=-m,-zmmul,-a,-c,-zca,-zaamo,-zalrsc,-f,-d,-zicsr -C strip=symbols -C relocation-model=static -C code-model=medium -C link-arg=-T${LINKER} -C link-arg=--no-relax -C link-arg=--nmagic"

build_one() {
  local bin="$1"
  echo "==> Building SDK-free RV64I+Xkeccak (Strict) guest: $bin (features: ${EXTRA_FEATURES:-none})" >&2
  (
    cd "$STAGE_DIR"
    CARGO_TARGET_DIR="$TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
      cargo build --release --locked --target riscv64imac-unknown-none-elf \
      -Zbuild-std=core --features "$EXTRA_FEATURES" --bin "$bin" >&2
  )
  local dst="$OUT_DIR/$bin"
  mkdir -p "$dst"
  cp "$TARGET_DIR/riscv64imac-unknown-none-elf/release/$bin" "$dst/program.elf"
  cat > "$dst/program.json" <<'EOF'
{
  "mem_conf": {
    "max_input_size": 65536,
    "max_output_size": 4096,
    "max_trusted_advice_size": 0,
    "max_untrusted_advice_size": 0,
    "stack_size": 131072,
    "heap_size": 0
  }
}
EOF
  local len sha
  len="$(wc -c < "$dst/program.elf" | tr -d ' ')"
  sha="$(sha256_file "$dst/program.elf")"
  printf '%s\t%s\t%s\n' "$bin" "$len" "$sha"
}

MANIFEST="$OUT_DIR/MANIFEST-binary-jolt.tsv"
: > "$MANIFEST"
build_one clob_slab_bj      | tee -a "$MANIFEST"
build_one clob_slab_warm_bj | tee -a "$MANIFEST"
