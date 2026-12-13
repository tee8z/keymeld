#!/usr/bin/env bash
# Build and run the libFuzzer targets in fuzz (docs/quality.md#fuzzing). Runs inside the
# nightly `fuzz` dev shell: `just fuzz <command>` here, or `just fuzz-remote` on a lab host.
#
# Usage, from anywhere in the checkout:
#   scripts/fuzz/fuzz.sh [options] <command> [arguments]
# Commands:
#   list                          the targets
#   check                         compile every target without building or running it, which is
#                                 the gate's step: nothing else compiles the fuzz crate
#   build                         build every target
#   smoke [--runs N]              run each target over its corpus and N new inputs (default 2000)
#   run <target> [--time S] [--jobs N]
#                                 fuzz one target for S seconds (default 600) in N processes
#                                 (default 4); stops at the first crash, timeout or memory blow-up
#   campaign [--time S] [--jobs N] [target...]
#                                 run each target in turn (default: all); exits 1 if any failed
#   cmin [target...]              minimize each working corpus, with the committed one, into
#                                 <work>/cmin/<target>; `remote.sh -f` copies it to fuzz/corpus
#   tmin <target> <input>         minimize a crash input (a path, or one relative to <work> such as
#                                 artifacts/<target>/crash-<sha1>) to <work>/tmin/<target>/<name>
#   clean                         delete the build directory; corpora and artifacts stay
# Options:
#   --work DIR            build directory, corpora, artifacts and logs (default target/fuzz)
#   --lock FILE           hold this lock (blocking) around builds and smoke runs
#   --campaign-lock FILE  hold this lock (blocking, logging while it waits) around each run
#   --min-free GB         refuse to build with less free disk than this (default 0)
#   --sanitizer NAME      cargo fuzz's sanitizer (default none)
#
# Targets build without a sanitizer by default: the crates are safe Rust, so bounds checks already
# catch what AddressSanitizer would, and the targets run faster without its checks. Debug
# assertions and overflow checks are on, so an arithmetic overflow on an input is a crash too.
# libFuzzer's RSS limit bounds memory either way; its per-allocation limit needs a sanitizer's
# allocator, so `--sanitizer address` adds it for a run that looks for one oversized allocation.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

work=$PWD/target/fuzz
build_lock=
campaign_lock=
min_free=0
sanitizer=none
while [[ ${1:-} == --* ]]; do
    case $1 in
        --work) work=$(realpath -m "$2") ;;
        --lock) build_lock=$2 ;;
        --campaign-lock) campaign_lock=$2 ;;
        --min-free) min_free=$2 ;;
        --sanitizer) sanitizer=$2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift 2
done
usage() { sed -n '5,28p' "$0" >&2; exit 2; }
[[ $# -ge 1 ]] || usage
command=$1
shift
if [[ $command != list && $command != clean ]]; then
    command -v cargo >/dev/null 2>&1 || { echo "cargo not found; enter nix develop .#fuzz" >&2; exit 2; }
    if [[ $command != check ]]; then
        cargo fuzz --version >/dev/null 2>&1 || { echo "cargo-fuzz not found; enter nix develop .#fuzz" >&2; exit 2; }
    fi
fi

# libFuzzer options every run shares. Each input gets 10 s and 2 GB, and (under a sanitizer) no
# single allocation may reach 1 GB: inputs are at most 64 KiB, so that would be unbounded.
limits=(-timeout=10 -rss_limit_mb=2048 -malloc_limit_mb=1024 -max_len=65536 -print_final_stats=1)

targets() {
    local file
    for file in fuzz/fuzz_targets/*.rs; do
        basename "$file" .rs
    done
}

known_target() {
    [[ -f fuzz/fuzz_targets/$1.rs ]] || { echo "no fuzz target $1; see 'list'" >&2; exit 2; }
}

# Run a command under the lock file $1, if one is set; wait for it, saying so.
locked() {
    local lock=$1
    shift
    if [[ -z $lock ]]; then
        "$@"
        return
    fi
    (
        exec 9>"$lock"
        if ! flock -n 9; then
            echo "$(date -u +%FT%TZ) waiting for $lock"
            flock 9
            echo "$(date -u +%FT%TZ) acquired $lock"
        fi
        "$@"
    )
}

binary() {
    echo "$work/build/$(rustc -vV | sed -n 's/^host: //p')/release/$1"
}

build() {
    local free
    free=$(df --output=avail -BG "$(dirname "$work")" | tail -n 1 | tr -dc 0-9)
    if [[ $free -lt $min_free ]]; then
        echo "only ${free}G free on $(hostname); fuzz builds need ${min_free}G" >&2
        exit 1
    fi
    mkdir -p "$work/build"
    # The lock file is committed: refuse to build with other dependency versions than review saw.
    cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null
    CARGO_TARGET_DIR="$work/build" cargo fuzz build --release --debug-assertions --sanitizer "$sanitizer"
}

# Directories a target reads inputs from: its working corpus first (new inputs go there), then
# the committed one.
corpora() {
    mkdir -p "$work/corpus/$1"
    echo "$work/corpus/$1"
    [[ -d fuzz/corpus/$1 ]] && echo "$PWD/fuzz/corpus/$1"
    return 0
}

smoke() {
    local runs=2000 target scratch failed=0
    [[ ${1:-} == --runs ]] && runs=$2
    build
    for target in $(targets); do
        scratch=$(mktemp -d)
        mkdir -p "$work/artifacts/$target"
        mapfile -t inputs < <(corpora "$target")
        echo "== $target"
        if ! "$(binary "$target")" "${limits[@]}" -seed=1 -runs="$runs" \
            -artifact_prefix="$work/artifacts/$target/" "$scratch" "${inputs[@]:1}" \
            >"$work/logs/smoke-$target.log" 2>&1; then
            echo "$target failed; see $work/logs/smoke-$target.log" >&2
            tail -n 30 "$work/logs/smoke-$target.log" >&2
            failed=1
        fi
        rm -rf "$scratch"
    done
    return "$failed"
}

fuzz_one() {
    local target=$1 time=$2 jobs=$3 log
    log=$work/logs/run-$target-$(date -u +%Y%m%dT%H%M%SZ).log
    mapfile -t inputs < <(corpora "$target")
    echo "$(date -u +%FT%TZ) fuzzing $target for ${time}s with $jobs jobs; log $log"
    local status=0
    "$(binary "$target")" "${limits[@]}" -fork="$jobs" -max_total_time="$time" \
        -artifact_prefix="$work/artifacts/$target/" "${inputs[@]}" >"$log" 2>&1 || status=$?
    grep -E '^#[0-9]+.*(cov|ft):' "$log" | tail -n 1 || true
    grep -E 'stat::(number_of_executed_units|peak_rss_mb)' "$log" || true
    if [[ $status -ne 0 ]]; then
        echo "$(date -u +%FT%TZ) $target stopped with status $status; artifacts in $work/artifacts/$target" >&2
        grep -E '^(==[0-9]+== ERROR|thread .* panicked|SUMMARY|artifact_prefix|Test unit written)' "$log" >&2 || true
    fi
    return "$status"
}

run() {
    local target=${1:?usage: run <target> [--time S] [--jobs N]} time=600 jobs=4
    known_target "$target"
    shift
    while [[ $# -gt 0 ]]; do
        case $1 in
            --time) time=$2 ;;
            --jobs) jobs=$2 ;;
            *) echo "unknown run option $1" >&2; exit 2 ;;
        esac
        shift 2
    done
    locked "$build_lock" build
    mkdir -p "$work/artifacts/$target"
    locked "$campaign_lock" fuzz_one "$target" "$time" "$jobs"
}

campaign() {
    local time=600 jobs=4 selected=() target failed=()
    while [[ $# -gt 0 ]]; do
        case $1 in
            --time) time=$2; shift 2 ;;
            --jobs) jobs=$2; shift 2 ;;
            *) known_target "$1"; selected+=("$1"); shift ;;
        esac
    done
    [[ ${#selected[@]} -gt 0 ]] || mapfile -t selected < <(targets)
    locked "$build_lock" build
    # The campaign lock is taken per target, so a mutation round can start between targets.
    for target in "${selected[@]}"; do
        mkdir -p "$work/artifacts/$target"
        locked "$campaign_lock" fuzz_one "$target" "$time" "$jobs" || failed+=("$target")
    done
    if [[ ${#failed[@]} -gt 0 ]]; then
        echo "failed: ${failed[*]}" >&2
        return 1
    fi
    echo "campaign done: ${selected[*]}"
}

cmin() {
    local selected=("$@") target
    [[ ${#selected[@]} -gt 0 ]] || mapfile -t selected < <(targets)
    for target in "${selected[@]}"; do
        known_target "$target"
        mapfile -t inputs < <(corpora "$target")
        rm -rf "$work/cmin/$target"
        mkdir -p "$work/cmin/$target" "$work/artifacts/$target"
        "$(binary "$target")" "${limits[@]}" -merge=1 "$work/cmin/$target" "${inputs[@]}" \
            >"$work/logs/cmin-$target.log" 2>&1
        echo "$target: $(find "$work/cmin/$target" -type f | wc -l) inputs, $(du -sh "$work/cmin/$target" | cut -f1)"
    done
}

tmin() {
    local target=${1:?usage: tmin <target> <input>} input=${2:?usage: tmin <target> <input>}
    known_target "$target"
    # A path relative to the work directory names an artifact there, as `remote.sh` needs.
    [[ -f $input ]] || input=$work/$input
    mkdir -p "$work/tmin/$target"
    local output option options=()
    output=$work/tmin/$target/$(basename "$input")
    # An earlier run's result must not pass for this one's, unless it is this run's input.
    [[ $output -ef $input ]] || rm -f "$output"
    # The crash minimizer sets the input length itself: with -max_len it aborts on an assertion
    # and writes an empty "minimized" input.
    for option in "${limits[@]}"; do
        [[ $option == -max_len=* ]] || options+=("$option")
    done
    "$(binary "$target")" "${options[@]}" -minimize_crash=1 -runs=100000 \
        -exact_artifact_path="$output" "$(realpath "$input")" >"$work/logs/tmin-$target.log" 2>&1 || true
    [[ -f $output ]] || { echo "no smaller crash found; see $work/logs/tmin-$target.log" >&2; exit 1; }
    echo "minimized to $output ($(wc -c <"$output") bytes)"
}

mkdir -p "$work/logs"
case $command in
    list) targets ;;
    check)
        RUSTFLAGS='--cfg fuzzing' CARGO_TARGET_DIR="$work/check" \
            cargo check --locked --bins --manifest-path fuzz/Cargo.toml
        ;;
    build) locked "$build_lock" build ;;
    smoke) locked "$build_lock" smoke "$@" ;;
    run) run "$@" ;;
    campaign) campaign "$@" ;;
    cmin) locked "$build_lock" build && cmin "$@" ;;
    tmin) locked "$build_lock" build && tmin "$@" ;;
    clean) rm -rf "$work/build" && echo "deleted $work/build" ;;
    *) echo "unknown command $command" >&2; usage ;;
esac
