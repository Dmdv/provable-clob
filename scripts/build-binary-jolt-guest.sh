#!/usr/bin/env bash
# Reproducible SDK-free pure RV64I + Xkeccak (DecodeMode::Strict) guest ELF builder
# for a16z/binary-jolt@dc577ca4 (works identically on macOS arm64 and Linux x86_64).
set -euo pipefail

abs_dir() {
  local dir="$1"
  mkdir -p "$dir"
  (cd "$dir" && pwd)
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUEST_DIR="$REPO_ROOT/guests/clob-binary-jolt-guest"
OUT_DIR="$(abs_dir "${1:-$REPO_ROOT/target/guest-artifacts/clob_slab_bj}")"
TARGET_DIR="$(abs_dir "${CARGO_TARGET_DIR:-$REPO_ROOT/target}/binary-jolt-guest-build")"
TOOLCHAIN="${GUEST_TOOLCHAIN:-1.99.1}"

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

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Symbols are stripped (and link.ld discards .comment) because symbol names hash the absolute
# checkout path and .comment records the host toolchain's LLD build path; neither is loaded.
# The medium code model keeps constant pools out of .text, so no $d mapping symbol is lost.
export RUSTC_BOOTSTRAP=1
export CARGO_UNSTABLE_TRIM_PATHS=true
export CARGO_PROFILE_RELEASE_TRIM_PATHS=all
export RUSTFLAGS="-C panic=abort -C target-feature=-m,-zmmul,-a,-c,-zca,-zaamo,-zalrsc,-f,-d,-zicsr -C strip=symbols -C relocation-model=static -C code-model=medium -C link-arg=-T${LINKER} -C link-arg=--no-relax -C link-arg=--nmagic"

echo "==> Building SDK-free RV64I+Xkeccak (Strict) guest: clob_slab_bj" >&2
(
  cd "$STAGE_DIR"
  CARGO_TARGET_DIR="$TARGET_DIR" RUSTUP_TOOLCHAIN="$TOOLCHAIN" \
    cargo build --release --locked --target riscv64imac-unknown-none-elf \
    -Zbuild-std=core --bin clob_slab_bj >&2
)

cp "$TARGET_DIR/riscv64imac-unknown-none-elf/release/clob_slab_bj" "$OUT_DIR/program.elf"
cat > "$OUT_DIR/program.json" <<'EOF'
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

len="$(wc -c < "$OUT_DIR/program.elf" | tr -d ' ')"
sha="$(sha256_file "$OUT_DIR/program.elf")"
printf 'clob_slab_bj\t%s\t%s\n' "$len" "$sha" | tee "$OUT_DIR/MANIFEST.tsv"
