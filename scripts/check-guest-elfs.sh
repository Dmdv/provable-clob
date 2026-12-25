#!/usr/bin/env bash
# Checks that built guest ELFs are the ones tracked in scripts/guest-elf-manifest.tsv, so that a
# benchmark cannot measure guests left over from an older revision.
#
# Usage:
#   ./scripts/check-guest-elfs.sh <guest-artifacts-dir> <guest>...
set -euo pipefail

if [[ $# -lt 2 ]]; then
  sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
fi

MANIFEST="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/guest-elf-manifest.tsv"
GUESTS="$1"
shift

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  else
    shasum -a 256 "$1" | cut -d ' ' -f 1
  fi
}

for guest in "$@"; do
  elf="$GUESTS/$guest/program.elf"
  want="$(awk -F '\t' -v guest="$guest" '$1 == guest { print $3 }' "$MANIFEST")"
  if [[ -z "$want" ]]; then
    echo "error: $guest is not listed in $MANIFEST" >&2
    exit 1
  fi
  if [[ ! -f "$elf" ]]; then
    echo "error: missing guest ELF $elf (run ./scripts/build-guests.sh and ./scripts/build-binary-jolt-guest.sh)" >&2
    exit 1
  fi
  got="$(sha256_of "$elf")"
  if [[ "$got" != "$want" ]]; then
    echo "error: stale guest ELF $elf: sha256 $got, manifest has $want (rebuild with ./scripts/build-guests.sh and ./scripts/build-binary-jolt-guest.sh)" >&2
    exit 1
  fi
done
