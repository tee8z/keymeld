#!/usr/bin/env bash
# Run a measured mutation campaign beside the builder's reserved small-job lane.
# Usage: lab-job NAME -- bash scripts/mutants/background.sh MEMORY_GB JOBS COMMAND [ARGS...]
set -euo pipefail
[[ $(hostname -s) == lab-builder ]] || { echo 'Run mutation campaigns on lab-builder.' >&2; exit 2; }
[[ $# -ge 3 && $1 =~ ^([1-9]|1[0-7])$ && $2 =~ ^([1-9]|1[0-4])$ ]] || {
    echo 'usage: background.sh MEASURED_MEMORY_GB(1-17) JOBS(1-14) COMMAND [ARGS...]' >&2
    exit 2
}
memory=$1 jobs=$2
shift 2
cd "$(git rev-parse --show-toplevel)"
[[ -z $(git status --porcelain --untracked-files=no) ]] || {
    echo 'Commit tracked changes first; a campaign tests one exact commit.' >&2
    exit 2
}
for argument in "$@"; do
    case $argument in
        --lock|--lock=*|--work|--work=*|--jobs|--jobs=*)
            echo 'The background launcher owns the work directory and job limit; omit --lock, --work and --jobs.' >&2
            exit 2
            ;;
    esac
done
exec lab-gate --project tee8z/keymeld --background --isolated --memory-gb "$memory" --jobs "$jobs" -- \
    nix develop --no-update-lock-file --command python3 scripts/mutants/mutants.py "$@" \
    --work "$PWD/target/mutants" --jobs "$jobs"
