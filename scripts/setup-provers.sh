#!/usr/bin/env bash
# Clones and pins upstream zkVM provers into third_party/{jolt,nullstar,binary-jolt}. The 4 runners
# share these 3 checkouts: jolt-runner (Dory) and jolt-akita-runner (Akita) both build against jolt.
#
# Usage:
#   ./scripts/setup-provers.sh [all|jolt|nullstar|binary-jolt]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
THIRD_PARTY="$REPO_ROOT/third_party"
SELECTOR="${1:-all}"

JOLT_URL="https://github.com/a16z/jolt.git"
JOLT_PIN="708e6a0519e372065b0f504e31c85fb7fe5b5bba"

NULLSTAR_URL="https://github.com/LayerZero-Labs/nullstar.git"
NULLSTAR_PIN="dc9b4942992c6928fee1c070b0f29a86042e6918"

BINARY_JOLT_URL="https://github.com/a16z/binary-jolt.git"
BINARY_JOLT_PIN="dc577ca4626586df17e26b4b92b4792a91643758"

setup_one() {
  local name="$1"
  local url="$2"
  local pin="$3"
  local dst="$THIRD_PARTY/$name"

  mkdir -p "$THIRD_PARTY"
  if [[ ! -d "$dst/.git" ]]; then
    echo "==> Cloning $name from $url into $dst"
    git clone --filter=blob:none "$url" "$dst"
  fi
  if ! git -C "$dst" rev-parse --verify "${pin}^{commit}" >/dev/null 2>&1; then
    echo "==> Fetching pinned commit $pin for $name"
    git -C "$dst" fetch origin "$pin"
  fi
  local cur
  cur="$(git -C "$dst" rev-parse HEAD 2>/dev/null || true)"
  if [[ "$cur" != "$pin" ]]; then
    git -C "$dst" checkout --detach "$pin"
  fi
  printf '  [OK] %-12s %s\n' "$name" "$(git -C "$dst" log -n 1 --oneline)"
}

case "$SELECTOR" in
  all)
    setup_one jolt "$JOLT_URL" "$JOLT_PIN"
    setup_one nullstar "$NULLSTAR_URL" "$NULLSTAR_PIN"
    setup_one binary-jolt "$BINARY_JOLT_URL" "$BINARY_JOLT_PIN"
    ;;
  jolt)
    setup_one jolt "$JOLT_URL" "$JOLT_PIN"
    ;;
  nullstar)
    setup_one nullstar "$NULLSTAR_URL" "$NULLSTAR_PIN"
    ;;
  binary-jolt)
    setup_one binary-jolt "$BINARY_JOLT_URL" "$BINARY_JOLT_PIN"
    ;;
  -h|--help)
    sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  *)
    echo "error: unknown selector '$SELECTOR'; expected all, jolt, nullstar, or binary-jolt" >&2
    exit 2
    ;;
esac
