#!/usr/bin/env bash
# RUSTC_WORKSPACE_WRAPPER for the coverage map (coverage.py): instrument the workspace crates
# only, so dependencies build as usual and each test's profile stays small. Build scripts run
# during the build, outside any test, and stay uninstrumented.
for argument; do
    [[ $argument == build_script_build ]] && exec "$@"
done
exec "$@" -C instrument-coverage
