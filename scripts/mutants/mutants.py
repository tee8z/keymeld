#!/usr/bin/env python3
"""Batched mutation testing for the workspace; docs/quality.md#mutation-testing has the rule.

cargo-mutants (https://mutants.rs/) builds and tests one mutant at a time: thousands of builds
and whole-suite runs for this workspace. This harness tests many mutants per build without
changing their verdicts:

  list    cargo-mutants lists every mutant (`--list --json --workspace`).
  map     One instrumented run of the whole suite records which code each test executes;
          nextest runs every test in its own process, so each test gets its own profile.
  plan    A mutant's covering tests are those that ran its function. Mutants no test covers
          are only built: UNVIABLE if they do not compile, else MISSED. The rest go into
          batches in which every test that runs covers exactly one of the batch's mutants. A
          mutant runs its --probe coolest covering tests first, --widen more if it survives,
          then all the rest. Plans are kept by id.
  run     Each batch writes all its mutants into a scratch copy, builds once, and runs only the
          chosen tests. A failing or timed-out test catches the one mutant it covers. Results
          are kept per plan and shard, so the shards of several hosts merge.
  report  Verdict totals, a burn-down per crate and area, and every MISSED mutant, public code
          first, from every plan's results for the --crate and --file selection.
  verify  Real cargo-mutants, one mutant at a time, on a sample of every verdict.
  all     list and map unless this code version has them, then plan and run rounds until
          every mutant is decided (one round with --shard or --limit), and report.
  clean   Delete the build trees; --all deletes the artifacts too.

Artifacts live in target/mutants/<code id>/, where the code id hashes the crates, lock files,
toolchain, and mutants.toml at HEAD: the list and the map are reused until the code changes.
Every build compiles the workspace, so run this on a build host (scripts/mutants/remote.sh).
"""

import argparse
import os
import shutil
import sys
from pathlib import Path

from common import ROOT, Stop, Work, code_version, log

ROUNDS = 4  # probes, wider probes, every remaining test, a retry for mutants that hit an error


def shard(text):
    try:
        index, count = (int(part) for part in text.split("/"))
    except ValueError:
        raise argparse.ArgumentTypeError("expected k/n, such as 1/2") from None
    if not 1 <= index <= count:
        raise argparse.ArgumentTypeError("expected 1 <= k <= n")
    return index, count


def arguments():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--work",
        type=Path,
        default=ROOT / "target" / "mutants",
        help="artifact and build directory (default: target/mutants)",
    )
    common.add_argument(
        "--lock",
        type=Path,
        help="hold this build flock around each batch, map run, and verify run; name the build "
        "lock itself (cargo.lock), never the batch.lock or gate.lock markers beside it",
    )
    common.add_argument("--jobs", type=int, default=int(os.environ.get('CARGO_BUILD_JOBS', '8')),
                        help="cargo build jobs (default: admitted job budget, otherwise 8)")
    common.add_argument(
        "--min-free-gb",
        type=int,
        default=40,
        help="stop before a build with less free disk (default: 40)",
    )

    selecting = argparse.ArgumentParser(add_help=False)
    selecting.add_argument(
        "--crate", action="append", help="only this crate (directory or package name); repeatable"
    )
    selecting.add_argument(
        "--file",
        action="append",
        help="only files matching this glob, such as '*/http.rs'; repeatable",
    )

    planning = argparse.ArgumentParser(add_help=False, parents=[selecting])
    planning.add_argument(
        "--batch-size", type=int, default=50, help="most mutants in one batch (default: 50)"
    )
    planning.add_argument(
        "--probe",
        type=int,
        default=1,
        help="covering tests a mutant runs on its first round; 0 runs all at once (default: 1)",
    )
    planning.add_argument(
        "--widen",
        type=int,
        default=4,
        help="more covering tests a probe survivor runs before all the rest (default: 4)",
    )

    running = argparse.ArgumentParser(add_help=False)
    running.add_argument(
        "--build-scope", choices=("packages", "workspace"), default="packages",
        help="build packages that contain selected tests, or the whole workspace (default: packages)",
    )
    running.add_argument(
        "--incremental", choices=("on", "off"), default="on",
        help="reuse Rust incremental compilation between batches (default: on)",
    )
    running.add_argument(
        "--shard",
        type=shard,
        default=(1, 1),
        help="test batches k, k+n, k+2n, ... of the plan (default: 1/1)",
    )
    running.add_argument("--limit", type=int, help="stop after this many batches")
    running.add_argument(
        "--timeout-multiplier",
        type=float,
        default=5,
        help="a test times out at this multiple of its baseline time",
    )
    running.add_argument(
        "--min-timeout",
        type=float,
        default=30,
        help="and never sooner than this many seconds (default: 30)",
    )

    mapping = argparse.ArgumentParser(add_help=False)
    mapping.add_argument(
        "--export-jobs", type=int, default=6, help="parallel llvm-cov exports (default: 6)"
    )

    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        epilog=__doc__.split("\n\n", 1)[1],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", parents=[common], help="list mutants with cargo-mutants")
    commands.add_parser("map", parents=[common, mapping], help="per-test coverage map")
    commands.add_parser("plan", parents=[common, planning], help="pack mutants into batches")
    runner = commands.add_parser("run", parents=[common, running], help="test the planned batches")
    runner.add_argument("--plan", help="the plan id to test (default: the latest plan)")
    commands.add_parser(
        "report", parents=[common, selecting], help="write mutants-report.md and JSON"
    )
    verifying = commands.add_parser(
        "verify", parents=[common, selecting], help="compare a sample with real cargo-mutants runs"
    )
    verifying.add_argument(
        "--per-class", type=int, default=5, help="mutants sampled from each verdict (default: 5)"
    )
    verifying.add_argument("--seed", type=int, default=1, help="sampling seed (default: 1)")
    verifying.add_argument(
        "--verify-timeout",
        type=int,
        help="cargo-mutants test timeout in seconds (default: 3x the baseline suite, at least 300)",
    )
    commands.add_parser(
        "all",
        parents=[common, mapping, planning, running],
        help="list and map if needed, then plan, run, and report",
    )
    cleaning = commands.add_parser("clean", parents=[common], help="delete the build trees")
    cleaning.add_argument("--all", action="store_true", help="delete every artifact too")
    options = parser.parse_args()
    if options.jobs < 1:
        parser.error('--jobs must be positive')
    if os.environ.get('LAB_GATE_ACTIVE'):
        if options.lock:
            parser.error('lab-gate already owns build admission; omit --lock to avoid nested locking')
        if options.jobs > int(os.environ['CARGO_BUILD_JOBS']):
            parser.error('--jobs exceeds the admitted build budget')
    return options


def main():
    options = arguments()
    if options.command == "clean":
        clean(options)
        return
    code, commit = code_version()
    work = Work(options.work, code, commit)
    log(f"commit {commit[:12]}, code {code}, artifacts in {work.dir}")

    # Imported here so `--help` and `clean` work without the build tools.
    from batches import Batches
    from coverage import map_coverage
    from listing import list_mutants
    from plan import plan
    from report import write_report
    from verify import verify

    command = options.command
    if command == "list" or (command == "all" and not work.path("mutants.json").is_file()):
        list_mutants(work)
    if command == "map" or (command == "all" and not work.path("coverage.json").is_file()):
        map_coverage(work, options)
    if command == "plan":
        plan(work, options)
    if command == "run":
        Batches(work, options, options.plan).run()
    if command == "all":
        # A round's plan depends on every earlier verdict, so only a whole, unlimited run on one
        # host goes on to the next round by itself.
        for _ in range(ROUNDS):
            plan_id, batches = plan(work, options)
            if not batches or not Batches(work, options, plan_id).run():
                break
            if options.shard != (1, 1) or options.limit:
                break
    if command in ("report", "all"):
        write_report(work, options.crate, options.file)
    if command == "verify":
        verify(work, options)
        write_report(work, options.crate, options.file)


def clean(options):
    root = options.work.resolve()
    names = ("scratch", "coverage", "verify")
    targets = [root] if options.all else [root / name for name in names]
    for target in targets:
        if target.exists():
            log(f"removing {target}")
            shutil.rmtree(target)


if __name__ == "__main__":
    try:
        main()
    except Stop as stop:
        print(f"mutants: {stop}", file=sys.stderr)
        sys.exit(1)
