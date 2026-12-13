"""`run`: test each planned batch in a scratch copy of the workspace, resumably and in shards.

For each batch: write every mutant into the scratch copy, build the test binaries once, run the
tests the plan chose for its mutants, and give each failing or timed-out test's verdict to the
one batch mutant it executes. A mutant that passes its tests is MISSED when they were all its
covering tests, and otherwise survives to the next round. A failed build is attributed through
rustc's diagnostics: the mutants the errors point at are UNVIABLE, and the batch builds again
without them.
"""

import json
import math
import os
import shutil
import socket
import time

from common import (
    HERE,
    MARK,
    ROOT,
    Stop,
    append_json_line,
    batch_records,
    build_lock,
    cargo_environment,
    copy_workspace,
    host_triple,
    log,
    require_free_space,
    restore_files,
    run_logged,
    short,
)
from coverage import read_junit

ATTRIBUTION_ROUNDS = 4  # builds that drop the mutants errors point at, before halving instead


def line_starts(text):
    starts = [0]
    index = text.find("\n")
    while index >= 0:
        starts.append(index + 1)
        index = text.find("\n", index + 1)
    return starts


def offset(starts, line, column):
    return starts[line - 1] + column - 1


class MutatedFile:
    """One file with several mutants applied, and the way back from its positions to theirs."""

    def __init__(self, original, mutants):
        starts = line_starts(original)
        edits = sorted(
            (offset(starts, *m["span"][:2]), offset(starts, *m["span"][2:]), m) for m in mutants
        )
        for (_, end, before), (start, _, after) in zip(edits, edits[1:]):
            if start < end:
                raise Stop(f"overlapping mutants in one batch: {before['name']}, {after['name']}")
        text = original
        for start, end, mutant in reversed(edits):  # later edits first keep earlier offsets valid
            text = text[:start] + mutant["replacement"] + MARK + text[end:]
        self.text = text
        self.starts = line_starts(text)
        self.original_starts = starts
        # (start, end) of each replacement in the new text, with the original span it replaced
        self.placed = []
        shift = 0
        for start, end, mutant in edits:
            length = len(mutant["replacement"] + MARK)
            self.placed.append((start + shift, start + shift + length, end, mutant))
            shift += length - (end - start)
        self.mutants = mutants

    def blame(self, span):
        """The mutant a diagnostic span in the new text points at, or None.

        A span that overlaps a replacement blames that mutant. Otherwise the span's position in
        the original text blames the batch mutant whose function contains it: a batch has at
        most one mutant in any function, its callers, and its callees.
        """
        line, column, end_line, end_column = span
        start = offset(self.starts, line, column)
        end = max(offset(self.starts, end_line, end_column), start + 1)
        original = start
        for new_start, new_end, old_end, mutant in self.placed:
            if new_start < end and start < new_end:
                return mutant
            if new_end <= start:
                original = start - (new_end - old_end)
        owners = [
            mutant
            for mutant in self.mutants
            if mutant["function_span"]
            and offset(self.original_starts, *mutant["function_span"][:2])
            <= original
            < offset(self.original_starts, *mutant["function_span"][2:])
        ]
        return owners[0] if len(owners) == 1 else None


class Scratch:
    """The copy of the workspace that batches mutate; restores itself after an interruption."""

    def __init__(self, work, code):
        self.root = work.scratch / "v2"
        self.dirty = work.scratch / "dirty.json"
        copy_workspace(self.root, code)
        self.restore()

    def restore(self):
        if self.dirty.is_file():
            restore_files(self.root, json.loads(self.dirty.read_text()))
            self.dirty.unlink()

    def apply(self, mutants):
        """Write `mutants` into the copy; returns {file: MutatedFile}."""
        self.restore()
        by_file = {}
        for mutant in mutants:
            by_file.setdefault(mutant["file"], []).append(mutant)
        self.dirty.write_text(json.dumps(sorted(by_file)))  # first, so a crash can undo it
        mutated = {}
        for relative, members in by_file.items():
            original = (ROOT / relative).read_text(encoding="utf-8")
            mutated[relative] = MutatedFile(original, members)
            (self.root / relative).write_text(mutated[relative].text, encoding="utf-8")
        return mutated


class Batches:
    """Runs batches for one shard and records each batch's verdicts as it finishes."""

    def __init__(self, work, options, plan_id=None):
        self.work = work
        self.options = options
        self.plan = work.read(f"plan-{plan_id or work.read('plan.json')['id']}.json")
        coverage = work.read("coverage.json")
        self.tests = coverage["tests"]
        self.binaries = coverage["binaries"]
        self.mutants = {m["name"]: m for m in work.read("mutants.json")["mutants"]}
        self.final = set(self.plan["final"])
        self.logs = work.dir / "logs"
        self.logs.mkdir(exist_ok=True)
        self.store = work.scratch / "nextest"
        # Tests never read debug info, and generating and linking it is most of an incremental
        # orchestrator build. Debug assertions and overflow checks stay on.
        # Incremental scratch builds never hit sccache source hashes and sccache refuses
        # CARGO_INCREMENTAL=1, so clear RUSTC_WRAPPER when incremental mode is enabled.
        extra = {
            "CARGO_PROFILE_DEV_DEBUG": 0,
            "CARGO_PROFILE_TEST_DEBUG": 0,
            "CARGO_INCREMENTAL": int(options.incremental == "on"),
        }
        if options.incremental == "on":
            extra["RUSTC_WRAPPER"] = ""
        self.environment = cargo_environment(options.jobs, **extra)

    def run(self):
        shard, shards = self.options.shard
        results = self.work.path(f"results-{self.plan['id']}-{shard}of{shards}.jsonl")
        done = {
            record["batch"]
            for record in batch_records(self.work)
            if record["plan"] == self.plan["id"]
        }
        batches = self.plan["batches"]
        todo = [i for i in range(len(batches)) if i % shards == shard - 1 and i not in done]
        log(
            f"plan {self.plan['id']} shard {shard}/{shards}: {len(todo)} batches to test, "
            f"{len(done)} done in all shards"
        )
        if self.options.limit:
            todo = todo[: self.options.limit]
        if not todo:
            return len(done) == len(batches)
        self.scratch = Scratch(self.work, self.work.code)
        try:
            for count, number in enumerate(todo, start=1):
                require_free_space(self.work.root, self.options.min_free_gb)
                record = self.test_batch(number, batches[number])
                append_json_line(results, record)
                tally = {}
                for verdict in record["verdicts"].values():
                    tally[verdict["verdict"]] = tally.get(verdict["verdict"], 0) + 1
                log(
                    f"batch {number} ({count}/{len(todo)}): "
                    + ", ".join(f"{n} {v}" for v, n in sorted(tally.items()))
                    + f"; {record['builds']} builds {record['build_seconds']}s, "
                    f"{record['tests_run']} tests {record['test_seconds']}s"
                )
        finally:
            self.scratch.restore()
        return len(done) + len(todo) == len(batches)

    def test_batch(self, number, batch):
        started = time.monotonic()
        log_path = self.logs / f"{self.plan['id']}-batch-{number}.log"
        log_path.unlink(missing_ok=True)
        members = [self.mutants[name] for name in batch["mutants"]]
        run = {name: self.plan["run"][name] for name in batch["mutants"]}
        targets = self.target_flags(
            {test for tests in run.values() for test in tests}, members[0]["package"]
        )
        build = Build(self, targets, log_path)

        verdicts = {}
        test_seconds, tests_run = 0.0, 0
        # One hold of the host's build lock per batch: a build of another lane would slow the
        # tests towards their timeouts, and each new wait can queue behind a long build.
        waited = time.monotonic()
        with build_lock(self.options.lock):
            waited = time.monotonic() - waited
            viable = build.viable(members, verdicts)
            tests = sorted({test for m in viable for test in run[m["name"]]})
            outcomes = {}
            if tests:
                tests_run = len(tests)
                test_started = time.monotonic()
                outcomes = self.run_tests(tests, targets, log_path, len(viable) == 1)
                test_seconds = time.monotonic() - test_started
        for mutant in viable:
            verdicts[mutant["name"]] = self.verdict(mutant["name"], outcomes)
        return {
            "plan": self.plan["id"],
            "batch": number,
            "crate": batch["crate"],
            "host": socket.gethostname(),
            "seconds": round(time.monotonic() - started),
            "lock_wait_seconds": round(waited),
            "builds": build.count,
            "build_seconds": round(build.seconds),
            "tests_run": tests_run,
            "test_seconds": round(test_seconds),
            "verdicts": verdicts,
        }

    def verdict(self, name, outcomes):
        """A failing test catches the mutant, else a timeout; passing all of them misses it."""
        run = self.plan["run"][name]
        if not run:
            # No test covers it, and it compiles.
            return {"verdict": "missed", "uncovered": True}
        results = [(outcomes.get(test), test) for test in run]
        for wanted in ("fail", "timeout"):
            for outcome, test in results:
                if outcome == wanted:
                    verdict = "caught" if wanted == "fail" else "timeout"
                    return {"verdict": verdict, "test": self.test_name(test)}
        missing = [test for outcome, test in results if outcome in (None, "error")]
        if missing:
            return {"verdict": "error", "detail": f"{self.test_name(missing[0])} did not run"}
        if name in self.final:
            return {"verdict": "missed", "tests": len(self.plan["covering"][name])}
        return {"verdict": "survived", "passed": run}

    def test_name(self, number):
        test = self.tests[number]
        return f"{test['binary']} {test['name']}"

    def target_flags(self, tests, mutated_package):
        """Select every covering test's package and target, including tests in dependent crates.

        With no covering tests, build the mutated package's default test targets. Package names
        are portable between the map's checkout and the scratch copy; absolute package IDs are not.
        """
        flags = set()
        packages = set()
        for binary_id in {self.tests[test]["binary"] for test in tests}:
            binary = self.binaries[binary_id]
            # Older maps lack package_name. Nextest binary IDs start with the package name.
            packages.add(binary.get("package_name", binary_id.split("::", 1)[0]))
            if binary["kind"] in ("lib", "proc-macro"):
                flags.add(("--lib",))
            else:
                flags.add((f"--{binary['kind']}", binary["name"]))
        scope = ["--workspace"]
        if self.options.build_scope == "packages":
            scope = [
                part
                for name in sorted(packages or {mutated_package})
                for part in ("--package", name)
            ]
        return scope + [part for flag in sorted(flags) for part in flag]

    def run_tests(self, tests, targets, log_path, alone):
        """{test number: "pass" | "fail" | "timeout" | "error"} for the tests run in the scratch copy.

        A batch with one mutant left stops at its first failure, which decides that mutant.
        """
        shutil.rmtree(self.store, ignore_errors=True)
        config = self.work.scratch / "nextest.toml"
        config.write_text(self.nextest_config(tests))
        command = ["cargo", "nextest", "run", "--locked", *targets]
        command += ["--fail-fast" if alone else "--no-fail-fast"]
        command += ["--no-tests=warn", "--profile", "mutants"]
        command += ["--config-file", str(config)]
        for expression in filter_expressions(self.tests, tests):
            command += ["-E", expression]
        runner_variable = "CARGO_TARGET_" + host_triple().upper().replace("-", "_") + "_RUNNER"
        test_env = dict(self.environment)
        test_env[runner_variable] = str(HERE / "test-runner.sh")
        status, _, output = run_logged(command, self.scratch.root, test_env, log_path)
        junit = self.store / "mutants" / "junit.xml"
        if not junit.is_file():
            raise Stop(f"nextest exited {status} without results; see {log_path}\n{output[-2000:]}")
        index = {(test["binary"], test["name"]): n for n, test in enumerate(self.tests)}
        return {
            index[(t["binary"], t["name"])]: t["outcome"]
            for t in read_junit(junit)
            if (t["binary"], t["name"]) in index
        }

    def nextest_config(self, tests):
        """A nextest profile with each test's timeout derived from its baseline time."""
        buckets = {}
        for test in tests:
            seconds = max(
                self.options.min_timeout,
                self.options.timeout_multiplier * self.tests[test]["seconds"],
            )
            buckets.setdefault(10 * math.ceil(seconds / 10), []).append(test)
        lines = [
            "[store]",
            f"dir = {json.dumps(str(self.store))}",
            "",
            "[profile.mutants]",
            "retries = 0",
            "fail-fast = false",
            f'slow-timeout = {{ period = "{max(buckets)}s", terminate-after = 1 }}',
            "",
            "[profile.mutants.junit]",
            'path = "junit.xml"',
        ]
        for seconds, members in sorted(buckets.items()):
            for expression in filter_expressions(self.tests, members):
                lines += [
                    "",
                    "[[profile.mutants.overrides]]",
                    f"filter = {json.dumps(expression)}",
                    f'slow-timeout = {{ period = "{seconds}s", terminate-after = 1 }}',
                ]
        return "\n".join(lines) + "\n"


def filter_expressions(all_tests, numbers, limit=60_000):
    """nextest filtersets selecting exactly these tests, each under `limit` characters."""
    by_binary = {}
    for number in numbers:
        test = all_tests[number]
        by_binary.setdefault(test["binary"], []).append(test["name"])
    expressions = []
    for binary, names in sorted(by_binary.items()):
        chunk = []
        for name in sorted(names):
            chunk.append(f"test(={name})")
            if sum(map(len, chunk)) > limit:
                expressions.append(f"binary_id(={binary}) & ({' | '.join(chunk)})")
                chunk = []
        if chunk:
            expressions.append(f"binary_id(={binary}) & ({' | '.join(chunk)})")
    return expressions


class Build:
    """Builds a batch's test binaries, dropping UNVIABLE mutants until the build succeeds."""

    def __init__(self, batches, targets, log_path):
        self.batches = batches
        self.targets = targets
        self.log_path = log_path
        self.count = 0
        self.seconds = 0.0

    def viable(self, members, verdicts):
        """The members that build together; records an UNVIABLE verdict for the others."""
        remaining = list(members)
        rounds = 0
        while remaining:
            mutated, errors = self.build(remaining)
            if errors is None:
                return remaining
            blamed = {}
            for message, spans in errors:
                for relative, span in spans:
                    mutant = mutated[relative].blame(span) if relative in mutated else None
                    if mutant is not None:
                        blamed.setdefault(mutant["name"], message)
            if blamed and rounds < ATTRIBUTION_ROUNDS:
                rounds += 1
            else:
                # The errors point at no mutant, or keep coming: find one culprit by halving.
                culprit = self.isolate(remaining)
                if culprit is None:
                    for mutant in remaining:
                        verdicts[mutant["name"]] = {
                            "verdict": "error",
                            "detail": f"no single mutant fails the build; see {self.log_path}",
                        }
                    return []
                blamed = {culprit["name"]: "its build fails on its own"}
            for name, message in blamed.items():
                verdicts[name] = {"verdict": "unviable", "detail": short(message, 300)}
            remaining = [m for m in remaining if m["name"] not in blamed]
        return remaining

    def isolate(self, candidates):
        while len(candidates) > 1:
            half = candidates[: len(candidates) // 2]
            candidates = half if self.build(half)[1] is not None else candidates[len(half) :]
        return candidates[0] if self.build(candidates)[1] is not None else None

    def build(self, mutants):
        """Apply `mutants` and build; returns (mutated files, None or [(message, spans)])."""
        mutated = self.batches.scratch.apply(mutants)
        command = ["cargo", "test", "--no-run", "--locked"]
        command += [*self.targets, "--message-format", "json"]
        started = time.monotonic()
        status, stdout, output = run_logged(
            command, self.batches.scratch.root, self.batches.environment, self.log_path
        )
        self.seconds += time.monotonic() - started
        self.count += 1
        if status == 0:
            return mutated, None
        errors = compile_errors(stdout, self.batches.scratch.root)
        if not errors:
            raise Stop(
                f"build failed without compiler errors; see {self.log_path}\n{output[-2000:]}"
            )
        return mutated, errors


def compile_errors(stdout, root):
    """[(message, [(file, [line, column, end line, end column])])] for each rustc error."""
    errors = []
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-message":
            continue
        diagnostic = message["message"]
        if not diagnostic["level"].startswith("error"):
            continue
        spans = []
        pending = list(diagnostic["spans"])
        for child in diagnostic.get("children", []):
            pending += child["spans"]
        while pending:
            span = pending.pop()
            relative = span["file_name"]
            if os.path.isabs(relative):
                relative = os.path.relpath(relative, root)
            spans.append(
                (
                    relative,
                    [
                        span["line_start"],
                        span["column_start"],
                        span["line_end"],
                        span["column_end"],
                    ],
                )
            )
            if span.get("expansion"):
                pending.append(span["expansion"]["span"])  # the macro call that produced it
        if spans:
            errors.append(((diagnostic.get("rendered") or diagnostic["message"]).strip(), spans))
    return errors
