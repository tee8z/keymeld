"""`verify`: test a sample of every harness verdict again, one mutant at a time.

Each sampled mutant is tested on its own in a separate copy of the workspace, against the whole
workspace's tests. The comparison measures whether batching changed any verdict; above all,
whether it ever called a mutant caught that a one-at-a-time run misses.

Where cargo-mutants can select exactly one mutant, it runs the test: `--re` with the mutant's
exact name and `--file` with its file. cargo-mutants 27.1 applies `--re` to every genre except
struct-field deletions, which only `--file` filters, so a file with such mutants selects several.
Those mutants are tested the way cargo-mutants would test them: the one edit applied, the test
binaries built (a failure is UNVIABLE), then the whole suite under one timeout.
"""

import json
import os
import random
import re
import shutil
import signal
import subprocess
import time

from batches import MutatedFile
from common import (
    ROOT,
    Stop,
    build_lock,
    cargo_environment,
    copy_workspace,
    log,
    require_free_space,
    restore_files,
    run_logged,
    write_json,
)
from report import agreement, merged_verdicts, verdict_class

OUTCOMES = ("caught", "missed", "timeout", "unviable")  # cargo-mutants' outcome counters
NEXTEST_TESTS_FAILED = 100
RUST_REGEX_SPECIAL = re.compile(r"([\\.+*?()|\[\]{}^$#&\-~])")


def exact(name):
    """A Rust regex matching exactly this mutant name."""
    return "^" + RUST_REGEX_SPECIAL.sub(r"\\\1", name) + "$"


def verify(work, options):
    selected, verdicts, records = merged_verdicts(work, options.crate, options.file)
    coverage = work.read("coverage.json")
    mutants = {m["name"]: m for m in selected}
    # Only a mutant tested beside others can owe its verdict to batching, so the classes a
    # batch decides are sampled from batches that built more than one mutant.
    shared = {
        name for record in records if len(record["verdicts"]) > 1 for name in record["verdicts"]
    }
    classes = {}
    for name, verdict in sorted(verdicts.items()):
        group = verdict_class(verdict)
        if group:
            classes.setdefault(group, []).append(name)
    chooser = random.Random(options.seed)
    sample = []
    for group, names in sorted(classes.items()):
        if group in ("caught", "timeout", "unviable"):
            names = [name for name in names if name in shared] or names
        sample += [(group, n) for n in chooser.sample(names, min(options.per_class, len(names)))]

    path = work.path("verify.json")
    results = json.loads(path.read_text()) if path.is_file() else {"mutants": []}
    done = {entry["name"] for entry in results["mutants"]}
    timeout = options.verify_timeout or max(300, 3 * coverage["wall_seconds"])
    tester = SingleMutant(work, options, timeout)
    log(f"verifying {len(sample)} mutants, {len(done)} already done; suite timeout {timeout}s")

    for count, (group, name) in enumerate(sample, start=1):
        if name in done:
            continue
        require_free_space(work.root, options.min_free_gb)
        started = time.monotonic()
        theirs, method = tester.test(mutants[name])
        seconds = round(time.monotonic() - started)
        results["mutants"].append(
            {
                "name": name,
                "harness": group,
                "cargo_mutants": theirs,
                "method": method,
                "seconds": seconds,
            }
        )
        write_json(path, results)
        log(
            f"[{count}/{len(sample)}] {group} -> {theirs} by {method} "
            f"({agreement(group, theirs)}, {seconds}s): {name}"
        )


class SingleMutant:
    """Tests one mutant at a time in the verify copy, against the whole workspace's tests."""

    def __init__(self, work, options, timeout):
        self.tree = work.verify / "v2"
        self.output = work.verify / "out"
        self.log_path = work.verify / "verify.log"
        self.options = options
        self.timeout = timeout
        self.environment = cargo_environment(options.jobs)
        copy_workspace(self.tree, work.code)

    def test(self, mutant):
        """(verdict, method) for `mutant`; the copy is clean again afterwards."""
        restore_files(self.tree, [mutant["file"]])
        try:
            if self.selects_exactly(mutant):
                return self.by_cargo_mutants(mutant), "cargo-mutants"
            return self.by_hand(mutant), "single edit, whole suite"
        finally:
            restore_files(self.tree, [mutant["file"]])

    def selection(self, mutant):
        return ["--workspace", "--re", exact(mutant["name"]), "--file", mutant["file"]]

    def selects_exactly(self, mutant):
        listed = subprocess.run(
            ["cargo", "mutants", "--list", *self.selection(mutant)],
            cwd=self.tree,
            env=self.environment,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split("\n")
        return [line for line in listed if line.strip()] == [mutant["name"]]

    def by_cargo_mutants(self, mutant):
        shutil.rmtree(self.output, ignore_errors=True)
        command = ["cargo", "mutants", "--in-place", *self.selection(mutant)]
        command += ["--test-workspace=true", "--test-tool=nextest", "--baseline=skip"]
        command += [f"--timeout={self.timeout}", "--build-timeout=3600"]
        command += ["--colors=never", "--output", str(self.output)]
        with build_lock(self.options.lock):
            run_logged(command, self.tree, self.environment, self.log_path)
        path = self.output / "mutants.out" / "outcomes.json"
        if not path.is_file():
            raise Stop(f"cargo mutants wrote no outcomes for {mutant['name']}; see {self.log_path}")
        summary = json.loads(path.read_text())
        found = [outcome for outcome in OUTCOMES if summary.get(outcome)]
        if summary.get("total_mutants") != 1 or len(found) != 1:
            raise Stop(f"unexpected cargo-mutants outcome for {mutant['name']}: {summary}")
        return found[0]

    def by_hand(self, mutant):
        original = (ROOT / mutant["file"]).read_text(encoding="utf-8")
        (self.tree / mutant["file"]).write_text(MutatedFile(original, [mutant]).text)
        with build_lock(self.options.lock):
            status, _, _ = run_logged(
                ["cargo", "nextest", "run", "--no-run", "--workspace", "--locked"],
                self.tree,
                self.environment,
                self.log_path,
            )
            if status != 0:
                return "unviable"
            return self.whole_suite()

    def whole_suite(self):
        """caught, missed, or timeout: the whole suite under one deadline, as cargo-mutants."""
        with open(self.log_path, "a") as log_file:
            process = subprocess.Popen(
                ["cargo", "nextest", "run", "--workspace", "--locked"],
                cwd=self.tree,
                env=self.environment,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=log_file,
            )
            try:
                status = process.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                return "timeout"
        if status not in (0, NEXTEST_TESTS_FAILED):
            raise Stop(
                f"nextest exited {status}, neither a pass nor failed tests; see {self.log_path}"
            )
        return "missed" if status == 0 else "caught"
