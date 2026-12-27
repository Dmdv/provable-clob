#!/usr/bin/env bash
# RUSTC_WRAPPER of the guest builds: makes crate IDs independent of the build host.
#
# Cargo hashes `rustc -vV`, which names the host triple, into the `-C metadata` of every crate. rustc
# derives crate IDs and symbol hashes from it and orders functions by them, so .text could be laid
# out differently on macOS and Linux. This wrapper replaces the value with a hash of what identifies
# the crate: package, version, crate name, crate types and features. Should two crates of one build
# ever share all of these, rustc reports colliding crate IDs and the build fails.
set -euo pipefail

identity="${CARGO_PKG_NAME:-} ${CARGO_PKG_VERSION:-}"
has_metadata=0
previous=""
for arg in "$@"; do
  case "$previous" in
    --crate-name|--crate-type|--cfg) identity+=" $arg" ;;
  esac
  if [[ "$arg" == metadata=* ]]; then has_metadata=1; fi
  previous="$arg"
done
if [[ "$has_metadata" -eq 0 ]]; then
  exec "$@"
fi

if command -v sha256sum >/dev/null 2>&1; then
  digest="$(printf '%s' "$identity" | sha256sum)"
else
  digest="$(printf '%s' "$identity" | shasum -a 256)"
fi
args=()
for arg in "$@"; do
  if [[ "$arg" == metadata=* ]]; then arg="metadata=${digest:0:16}"; fi
  args+=("$arg")
done
exec "${args[@]}"
