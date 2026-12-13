#!/usr/bin/env bash
# Per-test virtual address space cap for mutation batch runs (batches.py).
# Prevents allocation-bomb mutants (e.g. MAX_WIRE_BYTES `+` -> `*`) from
# OOM-killing the whole lab-gate cgroup; the offending test aborts with ENOMEM
# and nextest records the mutant as CAUGHT.
set -euo pipefail
ulimit -v "${MUTANTS_TEST_VMEM_KB:-4194304}"
exec "$@"
