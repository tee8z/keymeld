"""`map`: one instrumented run of the whole suite, recording which source each test executes.

nextest runs every test in its own process. profile-runner.sh points each test process at its
own profile directory, so exporting one directory gives exactly what that test executed. The
same run is the baseline: per-test outcomes and times, which set the batch timeouts.
"""

import json
import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ElementTree
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import (
    HERE,
    ROOT,
    Stop,
    build_lock,
    cargo_environment,
    host_triple,
    log,
    mapped_source,
    require_free_space,
    run_logged,
)

COLUMN = 1 << 16  # positions are encoded as line * COLUMN + column


def position(line, column):
    return line * COLUMN + column


# Installed over each workspace binary for the coverage run only. A test that clears the
# environment before starting the binary (tests/startup.rs) would otherwise lose the child's
# profile; the child takes its profile path from the test process that started it.
BINARY_SHIM = """#!{bash}
if [[ -z ${{LLVM_PROFILE_FILE:-}} && -r /proc/$PPID/environ ]]; then
    while IFS= read -r -d '' entry; do
        if [[ $entry == LLVM_PROFILE_FILE=* ]]; then export "$entry"; fi
    done </proc/$PPID/environ
fi
exec -a "$0" "$0.instrumented" "$@"
"""


def map_environment(jobs, **extra):
    """The instrumented build's environment. No caching wrapper may stand before the
    workspace wrapper: cargo would run `$RUSTC_WRAPPER rustc-coverage.sh rustc ...`, and
    sccache compiles the cacheable rlib units itself from the arguments it parsed, dropping
    the wrapper script and its `-C instrument-coverage`. Every workspace library linked as a
    dependency then loses its instrumentation, while the leaf test binaries (not cacheable)
    keep theirs: the map silently records lib-unittest coverage only, and every mutant whose
    killers live in an integration-test binary becomes a false MISSED."""
    environment = cargo_environment(jobs, **extra)
    environment["RUSTC_WRAPPER"] = ""
    return environment


def map_coverage(work, options):
    require_free_space(work.root, options.min_free_gb)
    build = work.coverage
    profiles = build / "profiles"
    shutil.rmtree(profiles, ignore_errors=True)
    profiles.mkdir(parents=True)
    target = build / "target"
    store = build / "nextest"
    shutil.rmtree(store, ignore_errors=True)
    runner_variable = "CARGO_TARGET_" + host_triple().upper().replace("-", "_") + "_RUNNER"
    environment = map_environment(
        options.jobs,
        CARGO_TARGET_DIR=target,
        RUSTC_WORKSPACE_WRAPPER=HERE / "rustc-coverage.sh",
        MUTANTS_PROFILES=profiles,
        LLVM_PROFILE_FILE=profiles / "other" / "%p.profraw",
        **{runner_variable: HERE / "profile-runner.sh"},
    )
    log_path = build / "map.log"

    log("building the instrumented test binaries")
    started = time.monotonic()
    with build_lock(options.lock):
        binaries_json = build / "binaries.json"
        metadata_json = build / "cargo-metadata.json"
        command = ["cargo", "nextest", "list", "--workspace", "--locked"]
        command += ["--list-type", "binaries-only", "--message-format", "json"]
        status, stdout, output = run_logged(command, ROOT, environment, log_path)
        if status != 0:
            raise Stop(f"instrumented build failed; see {log_path}\n{output[-3000:]}")
        binaries_json.write_text(stdout)
        command = ["cargo", "metadata", "--format-version=1", "--no-deps", "--locked"]
        status, stdout, _ = run_logged(command, ROOT, environment, log_path)
        metadata_json.write_text(stdout)
        metadata = json.loads(stdout)
        build_seconds = time.monotonic() - started
        binaries = json.loads(binaries_json.read_text())["rust-binaries"]
        executables = install_binary_shims(metadata, target)

        log(f"running every test with its own profile ({build_seconds:.0f}s to build)")
        config = build / "nextest.toml"
        config.write_text(
            f'[store]\ndir = "{store}"\n\n'
            "[profile.mutants-map]\nretries = 0\nfail-fast = false\n"
            # Instrumented builds run the heaviest tests (10,000-post reports, lifetime overflow
            # evidence) several times slower than plain ones; a test cut off here leaves its
            # mutants looking uncovered.
            'slow-timeout = { period = "900s", terminate-after = 1 }\n\n'
            '[profile.mutants-map.junit]\npath = "junit.xml"\n'
        )
        started = time.monotonic()
        # Reuse the build, so cargo does not put the real binaries back over the shims.
        command = ["cargo", "nextest", "run", "--binaries-metadata", binaries_json]
        command += ["--cargo-metadata", metadata_json, "--config-file", config]
        command += ["--profile", "mutants-map", "--no-fail-fast"]
        status, _, output = run_logged(command, ROOT, environment, log_path)
        wall_seconds = time.monotonic() - started
    junit = store / "mutants-map" / "junit.xml"
    if not junit.is_file():
        raise Stop(f"the coverage run produced no results; see {log_path}\n{output[-3000:]}")
    tests = read_junit(junit)
    failing = [test for test in tests if test["outcome"] != "pass"]
    log(f"{len(tests)} tests in {wall_seconds:.0f}s; {len(failing)} did not pass")

    log("exporting each test's executed regions")
    index = {(test["binary"], test["name"]): number for number, test in enumerate(tests)}
    executed = {}
    test_binaries = {binary_id: entry["binary-path"] for binary_id, entry in binaries.items()}
    directories = sorted((profiles / "tests").iterdir()) if (profiles / "tests").is_dir() else []
    exports = 0
    with ThreadPoolExecutor(max_workers=options.export_jobs) as pool:
        for identity, files in pool.map(
            lambda directory: export(directory, test_binaries, executables), directories
        ):
            number = index.get(identity)
            if number is None or tests[number]["outcome"] != "pass":
                continue  # a failing test covers nothing: it cannot tell mutants apart
            exports += 1
            for relative, ranges in files.items():
                executed.setdefault(relative, {})[str(number)] = ranges
    shutil.rmtree(profiles, ignore_errors=True)
    passing = sum(1 for test in tests if test["outcome"] == "pass")
    if exports < passing:
        log(f"warning: {passing - exports} passing tests left no profile; they cover nothing")
    gaps = attribution_gaps(tests, executed)
    if gaps:
        raise Stop(
            "no mapped source is attributed to any passing test of: "
            + ", ".join(gaps)
            + "\nEvery test binary drives workspace code, so an invisible binary means its "
            "coverage was lost, not that it covers nothing: an uninstrumented workspace "
            "library (a caching RUSTC_WRAPPER before rustc-coverage.sh), or lost profiles. "
            "A map written anyway would turn every mutant those tests kill into a false "
            "MISSED."
        )

    package_names = {entry["id"]: entry["name"] for entry in metadata["packages"]}
    work.write(
        "coverage.json",
        {
            "code": work.code,
            "commit": work.commit,
            "build_seconds": round(build_seconds),
            "wall_seconds": round(wall_seconds),
            "binaries": {
                binary_id: {
                    "kind": entry["kind"],
                    "name": entry["binary-name"],
                    "package": entry["package-id"],
                    "package_name": package_names[entry["package-id"]],
                }
                for binary_id, entry in binaries.items()
            },
            "tests": tests,
            "failing": [f"{test['binary']} {test['name']}" for test in failing],
            "executed": executed,
        },
    )
    log(f"coverage map written for {len(executed)} files")


def install_binary_shims(metadata, target):
    """Replace each built workspace binary with BINARY_SHIM; returns the instrumented binaries."""
    bash = shutil.which("bash")
    instrumented = []
    for package in metadata["packages"]:
        for target_entry in package["targets"]:
            if "bin" not in target_entry["kind"]:
                continue
            binary = target / "debug" / target_entry["name"]
            if not binary.is_file():
                continue  # no integration test needed this binary, so no test starts it
            real = binary.with_name(binary.name + ".instrumented")
            # A reused build relinks an unchanged binary to its deps/ file, which an earlier map
            # also left as `real`: renaming one link onto the other would do nothing, and the shim
            # would then overwrite the real binary through every link. Drop the old copy first.
            real.unlink(missing_ok=True)
            binary.replace(real)
            binary.write_text(BINARY_SHIM.format(bash=bash))
            binary.chmod(0o755)
            instrumented.append(str(real))
    return instrumented


# Binaries that legitimately attribute nothing to mapped sources. `keymeld-examples`'s
# lib unit test (`harness::rpc_batcher`) exercises only example-local RPC batching code
# under `examples/` and never executes any crate under `crates/`.
ATTRIBUTION_EXEMPT = {"keymeld-examples"}


def attribution_gaps(tests, executed):
    """Binary ids none of whose passing tests executed any mapped source."""
    attributed = {int(number) for per_test in executed.values() for number in per_test}
    with_passing = {test["binary"] for test in tests if test["outcome"] == "pass"}
    with_coverage = {tests[number]["binary"] for number in attributed}
    return sorted(with_passing - with_coverage - ATTRIBUTION_EXEMPT)


def junit_outcome(case):
    """pass, fail, timeout, or error (the test did not run) for one nextest junit test case.

    nextest writes a `<failure>` for a test that failed, aborted, or timed out, and an `<error>`
    for a test that passed but leaked handles (a pass, as nextest's exit status says) or could
    not be started. A skipped test did not run. Only a failure or a timeout can catch a mutant.
    """
    failure = case.find("failure")
    if failure is not None:
        return "timeout" if failure.get("type", "").endswith("timeout") else "fail"
    error = case.find("error")
    if error is None:
        return "error" if case.find("skipped") is not None else "pass"
    kind = error.get("type", "")
    if kind.endswith("passed but leaked handles"):
        return "pass"
    if "leaked handles so was marked failed" in kind:
        return "fail"
    return "error"


def read_junit(path):
    tests = []
    for case in ElementTree.parse(path).getroot().iter("testcase"):
        outcome = junit_outcome(case)
        tests.append(
            {
                "binary": case.get("classname"),
                "name": case.get("name"),
                "seconds": float(case.get("time") or 0),
                "outcome": outcome,
            }
        )
    return tests


def llvm_tool(name):
    sysroot = subprocess.run(
        ["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True
    ).stdout.strip()
    return str(Path(sysroot) / "lib" / "rustlib" / host_triple() / "bin" / name)


LLVM_PROFDATA = None
LLVM_COV = None


def export(directory, test_binaries, executables):
    """((binary id, test name), {file: merged executed ranges}) for one test's profiles."""
    global LLVM_PROFDATA, LLVM_COV
    if LLVM_COV is None:
        LLVM_PROFDATA, LLVM_COV = llvm_tool("llvm-profdata"), llvm_tool("llvm-cov")
    binary_id, name = (directory / "test").read_text().rstrip("\n").split("\t", 1)
    if binary_id not in test_binaries:
        real = os.path.realpath(binary_id)
        for candidate_id, candidate_path in test_binaries.items():
            if candidate_path == binary_id or os.path.realpath(candidate_path) == real:
                binary_id = candidate_id
                break
    profiles = sorted(str(path) for path in directory.glob("*.profraw"))
    if not profiles:
        return (binary_id, name), {}
    merged = directory / "test.profdata"
    subprocess.run(
        [LLVM_PROFDATA, "merge", "-sparse", "-o", str(merged), *profiles],
        check=True,
        capture_output=True,
    )
    objects = [test_binaries[binary_id]]
    if len(profiles) > 1:
        # The test started other processes; they may be workspace binaries.
        objects += executables
    command = [
        LLVM_COV,
        "export",
        "-format=text",
        "-skip-expansions",
        "-skip-functions",
        f"-instr-profile={merged}",
        objects[0],
    ]
    command += [f"-object={path}" for path in objects[1:]]
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    files = {}
    for entry in json.loads(result.stdout)["data"][0]["files"]:
        relative = os.path.relpath(entry["filename"], ROOT)
        if mapped_source(relative):
            ranges = executed_ranges(entry["segments"])
            if ranges:
                files[relative] = ranges
    return (binary_id, name), files


def executed_ranges(segments):
    """Merged, flattened [start, end, start, end, ...] positions that ran at least once.

    A segment starts a stretch of source with the count of the innermost region there; the
    stretch ends at the next segment. A segment without a count starts a stretch of no code.
    """
    flat = []
    for current, following in zip(segments, segments[1:]):
        line, column, count, has_count = current[:4]
        if not has_count or count <= 0:
            continue
        start, end = position(line, column), position(following[0], following[1])
        if flat and flat[-1] >= start:
            flat[-1] = max(flat[-1], end)
        else:
            flat += [start, end]
    return flat
