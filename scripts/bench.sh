#!/usr/bin/env bash
# Benchmark rustoot modes. PRoot is only an optional external comparator.
# Usage: scripts/bench.sh [ROOTFS] [OUT_JSON] [REPS]
set -euo pipefail

ROOTFS="${1:-${RUSTOOT_HOME:-$HOME/.rustoot}/distros/debian/rootfs}"
OUT="${2:-bench.json}"
REPS="${3:-30}"
DISTRO="$(basename "$(dirname "$ROOTFS")")"
RUSTOOT="${RUSTOOT:-$(pwd)/target/release/rustoot}"

args=(bench --distro "$DISTRO" --reps "$REPS" --json "$OUT" --modes interp,native,trace)
if [[ -n "${RUSTOOT_BENCH_BASELINE:-}" ]]; then
  args+=(--baseline-cmd "$RUSTOOT_BENCH_BASELINE")
  args+=(--modes interp,native,trace,proot)
fi
exec "$RUSTOOT" "${args[@]}"
