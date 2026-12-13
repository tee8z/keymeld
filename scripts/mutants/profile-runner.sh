#!/usr/bin/env bash
# nextest target runner for the coverage map (coverage.py). Every test runs in its own process,
# so giving each one its own profile directory records exactly what that test executed. A child
# process that keeps the environment writes into the same directory under its own pid.
set -euo pipefail
binary=$1
shift
if [[ ${NEXTEST_TEST_PHASE:-} == run ]]; then
    test=$(printf '%s\t%s' "$NEXTEST_BINARY_ID" "$NEXTEST_TEST_NAME")
    directory=$MUTANTS_PROFILES/tests/$(printf '%s' "$test" | sha256sum | cut -c1-24)
    mkdir -p "$directory"
    printf '%s\n' "$test" >"$directory/test"
else
    # Listing the tests also runs the binary; the map ignores those profiles.
    directory=$MUTANTS_PROFILES/other
    mkdir -p "$directory"
fi
LLVM_PROFILE_FILE=$directory/%p.profraw exec "$binary" "$@"
