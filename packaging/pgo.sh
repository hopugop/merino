#!/usr/bin/env bash
# Build a profile-guided-optimized (PGO) release binary.
#
#   packaging/pgo.sh [-- <workload command...>]
#
# 1. Builds an instrumented release binary/tests with `-Cprofile-generate`.
# 2. Runs a representative workload (default: the release test suite; override
#    with arguments after `--`, e.g. a load generator against `$MERINO_BIN`).
# 3. Merges the `.profraw` files with the toolchain's `llvm-profdata`.
# 4. Rebuilds with `-Cprofile-use`, leaving the optimized binary at
#    `target/release/merino`.
#
# Environment:
#   PGO_DIR           output dir for profiles (default: target/pgo)
#   MERINO_TARGET_CPU target-cpu for both stages (default: native)
#   RUSTFLAGS         extra flags preserved in both stages
#
# PGO profiles are tied to the target CPU and source revision; rerun after
# changing either. `native` makes the resulting binary non-portable.

set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

out_dir="${PGO_DIR:-$repo_root/target/pgo}"
profraw_dir="$out_dir/profraw"
mkdir -p "$out_dir"
rm -rf "$profraw_dir"
mkdir -p "$profraw_dir"

sysroot="$(rustc --print sysroot)"
host="$(rustc -vV | sed -n 's/^host: //p')"
llvm_profdata="$sysroot/lib/rustlib/$host/bin/llvm-profdata"
if [ ! -x "$llvm_profdata" ]; then
    llvm_profdata="$(command -v llvm-profdata || true)"
fi
if [ -z "$llvm_profdata" ] || [ ! -x "$llvm_profdata" ]; then
    echo "error: llvm-profdata not found; install the rustup component" \
        "'llvm-tools-preview' (rust-toolchain.toml already lists it)" >&2
    exit 1
fi

target_cpu="${MERINO_TARGET_CPU:-native}"
base_flags="${RUSTFLAGS:-} -C target-cpu=$target_cpu"

if [ "$#" -gt 0 ]; then
    if [ "$1" = "--" ]; then
        shift
    fi
    workload=("$@")
else
    workload=(cargo test --release --locked --quiet)
fi

echo "==> [1/4] Building instrumented binaries (-Cprofile-generate)"
RUSTFLAGS="$base_flags -Cprofile-generate=$profraw_dir" \
    cargo build --release --locked

echo "==> [2/4] Running workload to collect profiles"
MERINO_BIN="$repo_root/target/release/merino" \
RUSTFLAGS="$base_flags -Cprofile-generate=$profraw_dir" \
    "${workload[@]}"

shopt -s nullglob
profraws=("$profraw_dir"/*.profraw)
shopt -u nullglob
if [ "${#profraws[@]}" -eq 0 ]; then
    echo "error: workload produced no .profraw files in $profraw_dir" >&2
    exit 1
fi

echo "==> [3/4] Merging ${#profraws[@]} profile(s)"
"$llvm_profdata" merge -sparse "${profraws[@]}" -o "$out_dir/merged.profdata"

echo "==> [4/4] Rebuilding with -Cprofile-use"
RUSTFLAGS="$base_flags -Cprofile-use=$out_dir/merged.profdata" \
    cargo build --release --locked

echo "PGO binary ready: $repo_root/target/release/merino"
