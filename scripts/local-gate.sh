#!/usr/bin/env bash
# Phased local verification gate for tee8z/keymeld (matches Trupe / Order Up).
# Usage:
#   scripts/local-gate.sh [--factory-phase PHASE]
#
# When invoked by Order Up in a scoped tier (ORDER_UP_TIER=scoped|quick|pr),
# clippy, proptest, and tests automatically narrow to ORDER_UP_CARGO_P_ARGS /
# ORDER_UP_PACKAGES / ORDER_UP_NEXTEST_FILTER. Standalone runs (ORDER_UP_TIER
# unset), whitespace-only env values, and full/scheduled tiers run the complete
# workspace fail-closed.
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

is_scoped_tier() {
    case "${ORDER_UP_TIER:-full}" in
        scoped|quick|pr) return 0 ;;
        *) return 1 ;;
    esac
}

# Populate CARGO_SCOPE_ARGS with (-p pkg ...) for scoped Order Up runs when
# affected packages are non-empty after whitespace trimming, or (--workspace)
# fail-closed for standalone / empty / full runs.
resolve_cargo_scope() {
    CARGO_SCOPE_ARGS=(--workspace)
    if is_scoped_tier; then
        local -a parsed=()
        read -r -a parsed <<< "${ORDER_UP_CARGO_P_ARGS:-}"
        if ((${#parsed[@]} > 0)); then
            CARGO_SCOPE_ARGS=("${parsed[@]}")
        fi
    fi
}

# Return 0 when workspace package $1 defines a tests/properties.rs target.
# Discovered dynamically from crate manifests so new crates never require
# updating a hardcoded allowlist.
has_proptest_target() {
    local target_pkg="$1"
    local prop_file crate_dir pkg_name
    for prop_file in crates/*/tests/properties.rs */tests/properties.rs; do
        [[ -f "$prop_file" ]] || continue
        crate_dir="${prop_file%/tests/properties.rs}"
        [[ -f "$crate_dir/Cargo.toml" ]] || continue
        pkg_name="$(awk -F'"' '/^name[[:space:]]*=/{print $2; exit}' "$crate_dir/Cargo.toml")"
        if [[ "$pkg_name" == "$target_pkg" ]]; then
            return 0
        fi
    done
    return 1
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
            resolve_cargo_scope
            in_nix cargo clippy --locked "${CARGO_SCOPE_ARGS[@]}" --all-targets -- -D warnings
            ;;
        machete)
            in_nix cargo machete --with-metadata
            ;;
        proptest)
            if is_scoped_tier; then
                local -a pkgs=()
                read -r -a pkgs <<< "${ORDER_UP_PACKAGES:-}"
                if ((${#pkgs[@]} > 0)); then
                    local -a proptest_args=()
                    local pkg
                    for pkg in "${pkgs[@]}"; do
                        if has_proptest_target "$pkg"; then
                            proptest_args+=(-p "$pkg")
                        fi
                    done
                    if ((${#proptest_args[@]} == 0)); then
                        echo "proptest: no affected packages define tests/properties.rs; skipping"
                        return 0
                    fi
                    in_nix env PROPTEST_CASES="${PROPTEST_CASES:-256}" \
                        cargo test --locked "${proptest_args[@]}" --test properties
                    return 0
                fi
            fi
            in_nix env PROPTEST_CASES="${PROPTEST_CASES:-256}" \
                cargo test --locked --workspace --test properties
            ;;
        tests)
            resolve_cargo_scope
            local -a nextest_args=("${CARGO_SCOPE_ARGS[@]}" --locked)
            local nextest_filter=""
            if is_scoped_tier && [[ -n ${ORDER_UP_NEXTEST_FILTER:-} ]]; then
                nextest_filter="${ORDER_UP_NEXTEST_FILTER#"${ORDER_UP_NEXTEST_FILTER%%[![:space:]]*}"}"
                nextest_filter="${nextest_filter%"${nextest_filter##*[![:space:]]}"}"
                if [[ -n "$nextest_filter" ]]; then
                    nextest_args+=(-E "$nextest_filter")
                fi
            fi
            in_nix cargo nextest run "${nextest_args[@]}"
            in_nix cargo test "${CARGO_SCOPE_ARGS[@]}" --locked --doc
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
