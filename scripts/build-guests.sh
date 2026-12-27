#!/usr/bin/env bash
# Reproducible pure no_std RV64IMAC guest ELF builder for provable-clob.
# Uses Rust 1.101.0 + a16z/jolt@708e6a0519e372065b0f504e31c85fb7fe5b5bba linker flags
# without ZeroOS musl C cross-compilers (works identically on macOS arm64 and Linux x86_64).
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
GUEST_DIR="$REPO_ROOT/guests/clob-guest"
OUT_DIR="$(abs_dir "${1:-$REPO_ROOT/target/guest-artifacts}")"
# Cargo does not rebuild when RUSTC_WRAPPER changes, so its content names the build directory.
export RUSTC_WRAPPER="$REPO_ROOT/scripts/guest-rustc-wrapper.sh"
WRAPPER_ID="$(sha256_file "$RUSTC_WRAPPER" | cut -c 1-12)"
TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}/guest-build-$WRAPPER_ID")"
TOOLCHAIN="${GUEST_TOOLCHAIN:-1.101.0}"
# Compiler ablation knobs; the tracked manifest is recorded with both at their defaults.
OPT_LEVEL="${GUEST_OPT_LEVEL:-3}"
EXTRA_FEATURES="${GUEST_EXTRA_FEATURES:-}"

LINKER="$GUEST_DIR/linker.ld"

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

MEM_JSON='{
  "mem_conf": {
    "max_input_size": 65536,
    "max_output_size": 4096,
    "max_trusted_advice_size": 4096,
    "max_untrusted_advice_size": 4096,
    "stack_size": 131072,
    "heap_size": 524288
  }
}'

# 262,144 B = 512 Keccak-f advice entries (512 B each): keeps nullstar's RAM window at L = 17
# and fixed-size GKR at 512 slots; batches exceeding 512 permutations fail closed at discovery.
MEM_JSON_KECCAK_ADVICE='{
  "mem_conf": {
    "max_input_size": 65536,
    "max_output_size": 4096,
    "max_trusted_advice_size": 4096,
    "max_untrusted_advice_size": 262144,
    "stack_size": 131072,
    "heap_size": 524288
  }
}'

# Jolt no_std RV64IMAC rustflags (matching a16z/jolt@708e6a05 src/main.rs) plus --wrap=memset.
# Symbols are stripped (and linker.ld discards .comment) because symbol names hash the absolute
# checkout path and .comment records the host toolchain's LLD build path; neither is loaded.
# The medium code model keeps constant pools out of .text, so no $d mapping symbol is lost.
export RUSTC_BOOTSTRAP=1
export CARGO_UNSTABLE_TRIM_PATHS=true
export CARGO_PROFILE_RELEASE_TRIM_PATHS=all
export RUSTFLAGS="-Cpasses=lower-atomic -Cpanic=abort -Copt-level=${OPT_LEVEL} -Cllvm-args=-enable-machine-outliner=never -Cllvm-args=-max-store-memcpy=32 -Cllvm-args=-max-store-memset=32 -Cstrip=symbols -Clink-arg=-T${LINKER} -Clink-arg=--wrap=memcpy -Clink-arg=--wrap=memmove -Clink-arg=--wrap=memset --cfg=getrandom_backend=\"custom\""

build_one() {
  local bin="$1"
  local features="$2${EXTRA_FEATURES:+,$EXTRA_FEATURES}"
  local mem_json="${3:-$MEM_JSON}"
  echo "==> Building RV64IMAC guest: $bin (features: $features)" >&2
  (
    cd "$STAGE_DIR"
    CARGO_TARGET_DIR="$TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
      cargo build --release --locked --target riscv64imac-unknown-none-elf \
      --no-default-features --features "$features" --bin "$bin" >&2
  )
  local elf_src="$TARGET_DIR/riscv64imac-unknown-none-elf/release/$bin"
  local dst="$OUT_DIR/$bin"
  mkdir -p "$dst"
  cp "$elf_src" "$dst/program.elf"
  printf '%s\n' "$mem_json" > "$dst/program.json"
  local len sha
  len="$(wc -c < "$dst/program.elf" | tr -d ' ')"
  sha="$(sha256_file "$dst/program.elf")"
  printf '%s\t%s\t%s\n' "$bin" "$len" "$sha"
}

MANIFEST="$OUT_DIR/MANIFEST.tsv"
: > "$MANIFEST"
build_one clob_slab                "guest"                   | tee -a "$MANIFEST"
build_one clob_slab_feemul         "guest,fee-mul"           | tee -a "$MANIFEST"
build_one clob_slab_perorder       "guest,per-order-commit"  | tee -a "$MANIFEST"
build_one clob_btreemap            "guest,alloc"             | tee -a "$MANIFEST"
build_one clob_trusted             "guest"                   | tee -a "$MANIFEST"
build_one clob_slab_sha256         "guest"                   | tee -a "$MANIFEST"
build_one clob_slab_blake3         "guest"                   | tee -a "$MANIFEST"
build_one clob_slab_keccak_advice  "guest" "$MEM_JSON_KECCAK_ADVICE" | tee -a "$MANIFEST"
build_one clob_slab_warm           "guest"                   | tee -a "$MANIFEST"
build_one clob_slab_warm_keccak_advice "guest" "$MEM_JSON_KECCAK_ADVICE" | tee -a "$MANIFEST"

echo "==> Guest build manifest written to $MANIFEST"
