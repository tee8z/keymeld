#!/usr/bin/env bash
# nextest target runner for the coverage map (coverage.py). Every test runs in its own process,
# so giving each one its own profile directory records exactly what that test executed. A child
# process that keeps the environment writes into the same directory under its own pid.
set -euo pipefail
binary=$1
shift
if [[ ${NEXTEST_TEST_PHASE:-} == run ]]; then
    binary_id=${NEXTEST_BINARY_ID:-$binary}
    test_name=${NEXTEST_TEST_NAME:-}
    if [[ -z $test_name ]]; then
        prev=""
        for arg in "$@"; do
            if [[ $prev == --exact ]]; then
                test_name=$arg
                break
            fi
            prev=$arg
        done
    fi
    test=$(printf '%s\t%s' "$binary_id" "$test_name")
    directory=$MUTANTS_PROFILES/tests/$(printf '%s' "$test" | sha256sum | cut -c1-24)
    mkdir -p "$directory"
    printf '%s\n' "$test" >"$directory/test"
else
    # Listing the tests also runs the binary; the map ignores those profiles.
    directory=$MUTANTS_PROFILES/other
    mkdir -p "$directory"
fi
LLVM_PROFILE_FILE=$directory/%p.profraw exec "$binary" "$@"
