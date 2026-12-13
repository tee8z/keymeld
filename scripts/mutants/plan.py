"""`plan`: covering tests for every mutant, then batches in which every test that runs covers
exactly one of the batch's mutants.

A mutant's covering tests are those that ran any of its function (see `covering_tests`). The
packing rule makes each verdict unambiguous: a test that fails can only have failed because of
the one batch mutant it covers. It is the approved design's rule (covering tests disjoint) when
a batch runs every covering test, and it still holds when a mutant first runs only a few.

Testing goes in rounds. In the first, each mutant runs only its `--probe` coolest covering tests:
those that execute the fewest other mutants, then the fastest. Few of a mutant's tests are then
shut out of the batch, so many more mutants share one build. Most mutants fail a probe and are
CAUGHT. The next round runs every remaining covering test of the mutants that survived; a
mutant is MISSED only when all its covering tests have passed. `--probe 0` runs every covering
test in the first round. As a second guard, a batch never holds two mutants of one function, or
of a function and one it calls or contains, as far as a textual scan of the bodies can tell.
"""

import fnmatch
import hashlib
import json
import re
import time
from bisect import bisect_left
from collections import defaultdict

from common import ROOT, Stop, batch_records, log, mapped_source
from coverage import position

CONST_ITEM = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:"
)
CALL = re.compile(r"\b([A-Za-z_]\w*)\s*(?:::\s*<[^;{}]*?>\s*)?\(")
PATH = re.compile(r"\b([A-Z]\w*|Self)\s*(?:<[^;{}()]*?>)?\s*::\s*([a-z_]\w*)")
NOT_CALLS = set(
    "if while for match return loop fn in as move Some Ok Err None Box Vec String Arc matches "
    "format assert".split()
)
AMBIGUOUS = 3  # a callee name shared by more functions than this needs a qualified call


def plan(work, options):
    """Write plan-<id>.json for the undecided mutants of the selection; returns (id, batches)."""
    started = time.monotonic()
    listing = work.read("mutants.json")
    coverage = work.read("coverage.json")
    selected = select(listing["mutants"], options.crate, options.file)
    if not selected:
        raise Stop("no mutants match the selection")
    index = CoverageIndex(coverage)
    sources = Sources()
    # Verdicts are per mutant: one decided at this code by any earlier plan is not tested again.
    decided, passed = progress(batch_records(work))

    covering, likely, uncovered = {}, {}, []
    for mutant in selected:
        if mutant["name"] in decided:
            continue
        tests = covering_tests(mutant, index, sources)
        if tests:
            covering[mutant["name"]] = sorted(tests)
            likely[mutant["name"]] = probe_tests(mutant, index) & tests
        else:
            uncovered.append(mutant["name"])
    run, final = choose_tests(
        covering, likely, passed, coverage["tests"], options.probe, options.widen
    )

    # A mutant no test covers is still built, in a batch that runs no test: one that does not
    # compile is UNVIABLE, the rest are MISSED. The packing rule keeps compile errors attributable.
    unbuilt = set(uncovered)
    run.update({name: [] for name in uncovered})
    batches, bounds = [], {}
    for crate in sorted({mutant["crate"] for mutant in selected}):
        members = [m for m in selected if m["crate"] == crate and m["name"] in covering]
        if members:
            neighbours = call_graph(members, sources)
            for batch in pack(members, covering, run, neighbours, options.batch_size):
                batches.append({"crate": crate, "mutants": batch})
            per_test = defaultdict(int)
            for member in members:
                for test in covering[member["name"]]:
                    per_test[test] += 1
            bounds[crate] = max(per_test.values())
        alone = [m for m in selected if m["crate"] == crate and m["name"] in unbuilt]
        if alone:
            neighbours = call_graph(alone, sources)
            for batch in pack(alone, run, run, neighbours, options.batch_size):
                batches.append({"crate": crate, "mutants": batch})

    identity = hashlib.sha1(json.dumps([batches, run]).encode()).hexdigest()[:10]
    chosen = {mutant["name"] for mutant in selected}
    contents = {
        "id": identity,
        "code": work.code,
        "commit": work.commit,
        "selection": {"crates": options.crate or [], "files": options.file or []},
        "batch_size": options.batch_size,
        "probe": options.probe,
        "widen": options.widen,
        "mutants": sorted(chosen),
        "decided_earlier": len(chosen & set(decided)),
        "uncovered": uncovered,
        "covering": covering,
        "run": run,
        "final": sorted(final),
        "batches": batches,
        "all_tests_lower_bound": bounds,
    }
    # Kept by id, so that hosts running shards of one plan never test another plan's batches;
    # plan.json names the latest for `run` without --plan.
    work.write(f"plan-{identity}.json", contents)
    work.write("plan.json", {"id": identity})
    sizes = [len(batch["mutants"]) for batch in batches]
    probing = len(covering) - len(final)
    log(
        f"plan {identity}: {len(selected)} mutants: {len(chosen & set(decided))} decided earlier, "
        f"{len(uncovered)} executed by no test (built only), {len(covering)} to test "
        f"({probing} on probes only) in {len(batches)} batches of up to "
        f"{max(sizes, default=0)}, mean {sum(sizes) / max(len(sizes), 1):.1f}. Running every "
        f"covering test at once would need at least {sum(bounds.values())} batches "
        f"({time.monotonic() - started:.0f}s)"
    )
    return identity, len(batches)


def progress(records):
    """Decided verdicts, and the covering tests each surviving mutant has already passed."""
    decided, passed = {}, defaultdict(set)
    for record in records:
        for name, verdict in record["verdicts"].items():
            if verdict["verdict"] == "survived":
                passed[name].update(verdict["passed"])
            elif verdict["verdict"] != "error":
                decided[name] = verdict
    return decided, passed


def choose_tests(covering, likely, passed, tests, probe, widen):
    """Which covering tests each mutant runs this round, and the mutants for which that is all.

    A mutant runs `probe` covering tests in its first round and `widen` more in its second,
    then every covering test it has not passed. Each probe is one of the coolest tests: those
    covering the fewest mutants still to test, then the fastest, chosen from the tests that ran
    the mutated span itself when there are any. A mutant that runs all its remaining covering
    tests is final: it is MISSED if they all pass.
    """
    load = defaultdict(int)
    for members in covering.values():
        for test in members:
            load[test] += 1
    run, final = {}, set()
    for name, members in covering.items():
        done = passed.get(name, set())
        remaining = [test for test in members if test not in done]
        if not remaining:
            raise Stop(f"{name} passed every covering test without a MISSED verdict")
        steps = [step for step in (probe, probe + widen) if probe and step > len(done)]
        count = steps[0] - len(done) if steps else len(remaining)
        if count >= len(remaining):
            run[name] = remaining
            final.add(name)
            continue
        candidates = [test for test in remaining if test in likely[name]] or remaining
        coolest = sorted(candidates, key=lambda test: (load[test], tests[test]["seconds"], test))
        if len(coolest) < count:  # too few ran the span itself; fill up with the others
            coolest += sorted(
                (test for test in remaining if test not in coolest),
                key=lambda test: (load[test], tests[test]["seconds"], test),
            )
        run[name] = sorted(coolest[:count])
    return run, final


def select(mutants, crates, files):
    chosen = []
    for mutant in mutants:
        if crates and mutant["crate"] not in crates and mutant["package"] not in crates:
            continue
        if files and not any(fnmatch.fnmatch(mutant["file"], pattern) for pattern in files):
            continue
        chosen.append(mutant)
    return chosen


class CoverageIndex:
    """Which tests executed a stretch of a file, from the map's merged ranges."""

    def __init__(self, coverage):
        self.files = {}
        for relative, per_test in coverage["executed"].items():
            self.files[relative] = [
                (int(test), ranges[0::2], ranges[1::2]) for test, ranges in per_test.items()
            ]
        self.passing = {
            number for number, test in enumerate(coverage["tests"]) if test["outcome"] == "pass"
        }

    def tests(self, relative, start, end):
        """Tests that executed any position in [start, end)."""
        found = set()
        for test, starts, ends in self.files.get(relative, ()):
            last = bisect_left(starts, end) - 1  # the last range starting before `end`
            if last >= 0 and ends[last] > start:
                found.add(test)
        return found


class Sources:
    """Cached lines of the workspace's Rust sources."""

    def __init__(self):
        self.cache = {}
        # Every Rust file of the crates, tests included: an integration test can use a constant.
        self.rust = sorted(
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "crates").glob("*/**/*.rs")
            if "/target/" not in path.as_posix()
        )

    def lines(self, relative):
        if relative not in self.cache:
            self.cache[relative] = (ROOT / relative).read_text(encoding="utf-8").split("\n")
        return self.cache[relative]

    def text(self, relative, span):
        """Source text of a [line, column, end line, end column] span."""
        lines = self.lines(relative)
        if span[0] == span[2]:
            return lines[span[0] - 1][span[1] - 1 : span[3] - 1]
        middle = lines[span[0] : span[2] - 1]
        return "\n".join(
            [lines[span[0] - 1][span[1] - 1 :], *middle, lines[span[2] - 1][: span[3] - 1]]
        )


def covering_tests(mutant, index, sources):
    """Every test that may execute the mutated code: those that ran any of its function.

    The map cannot say which tests ran one token. rustc maps the spans of the code it generates,
    so an operator such as `&&`, a `!`, or a match arm returning a literal often lies between
    regions; and `a && b && c` evaluates its second `&&` even when `b` does not run, so no
    nearby region stands in for it. A function's entry runs whenever any of its code does, so
    its tests are a superset of the mutant's: safe for packing, where a missing test could pin
    a failure on the wrong mutant.
    """
    if mutant["function_span"]:
        return span_tests(index, mutant["file"], mutant["function_span"])
    # A `const` or `static` initializer: constants are evaluated while compiling, so no test
    # executes them. A changed value matters wherever the item is used.
    used = item_use_tests(mutant, index, sources)
    return set(index.passing) if used is None else used


def probe_tests(mutant, index):
    """The covering tests that ran the mutated span itself: the likeliest to catch it."""
    return span_tests(index, mutant["file"], mutant["span"])


def span_tests(index, relative, span):
    start = position(span[0], span[1])
    return index.tests(relative, start, max(position(span[2], span[3]), start + 1))


FUNCTION = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*fn\s")


def indentation(text):
    return len(text) - len(text.lstrip())


def enclosing_function(lines, line):
    """(first, last) lines of the innermost `fn` containing `line`, from rustfmt's layout.

    rustfmt closes a function's body with a `}` at the indentation of its `fn`, or closes a
    one-line body on the `fn` line itself.
    """
    for number in range(line, 0, -1):
        match = FUNCTION.match(lines[number - 1])
        if not match:
            continue
        if number != line and len(match.group(1)) >= indentation(lines[line - 1]):
            continue  # a function beside `line` or before it, not around it
        last = function_end(lines, number, match.group(1))
        if last is not None and last >= line:
            return number, last
        # That function ended before `line`; an outer one may still contain it.
    return None


def function_end(lines, first, indent):
    signature = lines[first - 1].rstrip()
    if signature.endswith("}") and signature.count("{") == signature.count("}"):
        return first  # a one-line function
    for number in range(first + 1, len(lines) + 1):
        text = lines[number - 1]
        if text.startswith(indent + "}") or (
            text.strip() == "}" and indentation(text) < len(indent)
        ):
            return number
    return None


def function_body_start(lines, first, last):
    """First body line in rustfmt's layout, or None when the signature is ambiguous.

    A const generic in a parameter type can affect an extractor before the handler is entered.
    Such a use cannot inherit only the handler body's runtime coverage.
    """
    indent = indentation(lines[first - 1])
    for number in range(first, last + 1):
        text = lines[number - 1].rstrip()
        if indentation(text) <= indent and (text.endswith("{") or ("{" in text and text.endswith("}"))):
            return number
    return None


def item_use_tests(mutant, index, sources):
    """Tests that ran a function using the item; None when a use is outside any mapped function.

    Uses in other constants are followed to their own uses. A use outside a function, such as
    an array length in a type or a use in an integration test file, could matter to any test.
    """
    name = item_name(sources.lines(mutant["file"]), mutant["span"][0])
    if name is None:
        return None
    tests, seen, pending = set(), {name}, [name]
    while pending:
        current = pending.pop()
        word = re.compile(rf"\b{re.escape(current)}\b")
        for relative in sources.rust:
            lines = sources.lines(relative)
            for number, text in enumerate(lines, start=1):
                if not word.search(text) or text.lstrip().startswith("//"):
                    continue
                enclosing = item_name(lines, number)
                if enclosing == current:
                    continue  # the item's own definition
                if enclosing is not None:
                    if enclosing not in seen:
                        seen.add(enclosing)
                        pending.append(enclosing)
                    continue
                function = enclosing_function(lines, number)
                if function is None or not mapped_source(relative):
                    return None
                body = function_body_start(lines, *function)
                if body is None or number <= body:
                    return None  # parameter/return types may run code without entering the body
                tests |= span_tests(index, relative, (function[0], 1, function[1] + 1, 1))
    return tests


def item_name(lines, line):
    """The `const` or `static` item whose definition contains `line`, if any."""
    for number in range(line, max(0, line - 40), -1):
        text = lines[number - 1]
        match = CONST_ITEM.match(text)
        if match:
            return match.group(1)
        if FUNCTION.match(text):
            return None  # a parameter-type use is not part of the preceding const definition
        if number != line and text.rstrip().endswith((";", "}", "{")):
            return None  # the end of an earlier statement or item, or the start of a block
    return None


def function_key(mutant):
    if mutant["function_span"]:
        return (mutant["file"], *mutant["function_span"][:2])
    return (mutant["file"], "item", mutant["span"][0])


def simple_name(function):
    return function.rsplit("::", 1)[-1]


def qualifier(function):
    if "::" not in function:
        return None
    owner = function.rsplit("::", 1)[0]
    if owner.startswith("<impl") and " for " in owner:
        owner = owner.rsplit(" for ", 1)[1].rstrip(">")
    return re.sub(r"<.*", "", owner.lstrip("<")).strip() or None


def call_graph(mutants, sources):
    """Function key -> keys of functions it calls, is called by, contains, or is contained in."""
    functions = {}
    for mutant in mutants:
        key = function_key(mutant)
        if key in functions or not mutant["function_span"]:
            continue
        body = sources.text(mutant["file"], mutant["function_span"])
        owner = qualifier(mutant["function"])
        qualified = {
            (owner if left == "Self" else left, right) for left, right in PATH.findall(body)
        }
        functions[key] = {
            "file": mutant["file"],
            "span": mutant["function_span"],
            "simple": simple_name(mutant["function"]),
            "owner": owner,
            "calls": (set(CALL.findall(body)) - NOT_CALLS) | {right for _, right in qualified},
            "qualified": qualified,
        }
    by_simple = defaultdict(list)
    for key, function in functions.items():
        by_simple[function["simple"]].append(key)

    neighbours = defaultdict(set)
    for caller_key, caller in functions.items():
        for name in caller["calls"]:
            for callee_key in by_simple.get(name, ()):
                callee = functions[callee_key]
                if callee_key == caller_key:
                    continue
                if (
                    len(by_simple[name]) > AMBIGUOUS
                    and (callee["owner"], name) not in caller["qualified"]
                    and callee["owner"] != caller["owner"]
                ):
                    continue
                neighbours[caller_key].add(callee_key)
                neighbours[callee_key].add(caller_key)
    by_file = defaultdict(list)
    for key, function in functions.items():
        by_file[function["file"]].append(key)
    for keys in by_file.values():
        for outer_key in keys:
            for inner_key in keys:
                if outer_key != inner_key and contains(
                    functions[outer_key]["span"], functions[inner_key]["span"]
                ):
                    neighbours[outer_key].add(inner_key)
                    neighbours[inner_key].add(outer_key)
    return neighbours


def contains(outer, inner):
    return (outer[0], outer[1]) <= (inner[0], inner[1]) and (inner[2], inner[3]) <= (
        outer[2],
        outer[3],
    )


def pack(mutants, covering, run, neighbours, size):
    """First-fit batches, the mutants with the most covering tests placed first.

    A mutant joins a batch only if the tests it runs execute no member, and no member runs a
    test that executes it. Test and function sets are bit masks, so a check is a few ANDs.
    """
    function_bit = {}
    for mutant in mutants:
        function_bit.setdefault(function_key(mutant), 1 << len(function_bit))
    order = sorted(
        mutants,
        key=lambda m: (-len(covering[m["name"]]), m["file"], m["span"][0], m["span"][1], m["name"]),
    )
    batches = []  # [names, tests run, tests executing a member, functions]
    for mutant in order:
        runs, executes = mask(run[mutant["name"]]), mask(covering[mutant["name"]])
        key = function_key(mutant)
        own = function_bit[key]
        blocked = own
        for neighbour in neighbours.get(key, ()):
            blocked |= function_bit.get(neighbour, 0)
        for batch in batches:
            if (
                len(batch[0]) < size
                and not runs & batch[2]
                and not executes & batch[1]
                and not blocked & batch[3]
            ):
                batch[0].append(mutant["name"])
                batch[1] |= runs
                batch[2] |= executes
                batch[3] |= own
                break
        else:
            batches.append([[mutant["name"]], runs, executes, own])
    return [sorted(batch[0]) for batch in batches]


def mask(tests):
    bits = 0
    for test in tests:
        bits |= 1 << test
    return bits
