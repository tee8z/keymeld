#!/usr/bin/env bash
# Phased local verification gate for tee8z/keymeld (matches Trupe / Order Up).
# Usage:
#   scripts/local-gate.sh [--factory-phase PHASE]
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
export CARGO_INCREMENTAL=0
export SQLX_OFFLINE=true

phase=""
while (($#)); do
    case $1 in
        --factory-phase)
            [[ $# -ge 2 ]] || { echo "--factory-phase needs a name" >&2; exit 2; }
            phase=$2
            shift 2
            ;;
        *)
            echo "usage: scripts/local-gate.sh [--factory-phase format|nix-eval|fuzz|clippy|machete|proptest|tests]" >&2
            exit 2
            ;;
    esac
done

in_nix() {
    if [[ -n ${IN_NIX_SHELL:-} ]]; then
        "$@"
    else
        nix develop --no-update-lock-file --command "$@"
    fi
}

run_phase() {
    case $1 in
        format)
            in_nix cargo fmt --all --check
            ;;
        nix-eval)
            nix flake check --no-build --no-update-lock-file
            ;;
        fuzz)
            nix develop .#fuzz --no-update-lock-file --command bash scripts/fuzz/fuzz.sh check
            ;;
        clippy)
            in_nix cargo clippy --locked --workspace --all-targets -- -D warnings
            ;;
        machete)
            in_nix cargo machete --with-metadata
            ;;
        proptest)
            in_nix env PROPTEST_CASES="${PROPTEST_CASES:-256}" cargo test --locked --workspace --test properties
            ;;
        tests)
            in_nix cargo nextest run --workspace --locked
            in_nix cargo test --workspace --locked --doc
            ;;
        *)
            echo "unknown phase: $1" >&2
            exit 2
            ;;
    esac
}

if [[ -n $phase ]]; then
    run_phase "$phase"
else
    for p in format nix-eval fuzz clippy machete proptest tests; do
        echo "=== gate phase: $p ==="
        run_phase "$p"
    done
fi
