"""Join line coverage with per-function complexity into CRAP scores; scripts/crap.sh runs it.

CRAP(f) = comp(f)^2 * (1 - cov(f))^3 + comp(f), where comp is cyclomatic complexity from
rust-code-analysis and cov is covered lines over instrumented lines inside the function's span.

Measurement choices (docs/quality.md explains them for readers of the report):
- A closure belongs to the function that contains it. rust-code-analysis reports closures as
  nested spaces, and a space's `cyclomatic.sum` already adds every nested space, each with its
  own base of 1. The closure's lines are inside the function's span, so they count towards its
  coverage too.
- A named `fn` nested inside another function is reported on its own; its complexity and lines
  are taken out of the enclosing function.
- A closure outside any function (a static initializer) is reported as `<closure>`.
- A function without instrumented lines has coverage 0. With complexity 3 or less it still
  scores under 20.
- Functions that `macro_rules!` or derives generate are not scored: rust-code-analysis sees
  only the macro's token tree, and their coverage lines fall outside any scored span.
- Test code is reported for information but never fails the run: files in a `tests/`
  directory (the black-box suites, and the in-crate tests in `tests/internal/` that `src/` loads
  through `#[cfg(test)]` declarations), files reached through a `#[cfg(test)]` module
  declaration, items under `#[cfg(test)]` or under a `TEST_FEATURES` feature, `tests.rs`, and
  `*_tests.rs`. `examples/` and build scripts are in scope.
- A test-only statement, match arm, or struct field inside a production function is test code on
  its own lines only. The function keeps its scope, and its complexity and coverage still count
  the block, because rust-code-analysis measures the file as the test build compiles it.

`--check-layout` checks where test code lives instead of scoring it (docs/quality.md "Where tests
go"): no file under a crate's `src/` is test code, no production file there holds an inline test
module, nothing sits at `tests/internal/main.rs`, and every Rust file is reached and every module
declaration resolves.

`--static` checks complexity alone, for the light check before a PR joins a stack (docs/quality.md
"How a PR merges"): every in-scope function that a unified diff (`--changed`, as `git diff -U0`
from the repository root writes it) adds or changes must have complexity 19 or less (`--max-complexity`). No
coverage is read, so a function that only loses coverage passes here and fails the full gate.
"""

import argparse
import json
import os
import re
import sys
from bisect import bisect_left, bisect_right
from pathlib import Path

GATED = ("production", "example", "build")
# Cargo features that gate test support, so `#[cfg(feature = "...")]` on one marks test code.
# A seam another crate's tests reach cannot be `#[cfg(test)]`, because a `cfg(test)` item is
# invisible across a crate boundary (docs/quality.md, "Where tests go"). Such a seam is test
# support, like the orch-test-fixtures dev-crate: no test asserts what it does, it is what the
# tests are built from. Only a dev-dependency may enable a feature named here, and no crate's
# `default` features may reach one; scripts/tests/test_test_support_features.py fails the lint
# as soon as production code can turn one on.
TEST_FEATURES = ("test-support",)
CRAP_BUCKETS = (5, 10, 20, 30, 50, 100, 500)
RAW_STRING = re.compile(r'[bc]?r(#*)"')
IDENTIFIER = re.compile(r"(?:r#)?[^\W\d]\w*")
NUMBER = re.compile(r"\d\w*")


def lex(text):
    """Identifiers, punctuation, and strings as (kind, value, line); comments and chars dropped."""
    tokens = []
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            line += text.count("\n", i, j)
            i = j
        elif raw := RAW_STRING.match(text, i):
            close = '"' + raw.group(1)
            end = text.find(close, raw.end())
            end = n if end < 0 else end
            tokens.append(("str", text[raw.end() : end], line))
            line += text.count("\n", i, end)
            i = end + len(close)
        elif c == '"' or (c in "bc" and text.startswith('"', i + 1)):
            start = j = i + (1 if c == '"' else 2)
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            tokens.append(("str", text[start:j], line))
            line += text.count("\n", i, j)
            i = j + 1
        elif c == "'" or (c == "b" and text.startswith("'", i + 1)):
            j = i + (1 if c == "'" else 2)
            if text.startswith("\\", j):
                i = text.find("'", j + 2) + 1 or n
            elif j + 1 < n and text[j + 1] == "'":
                i = j + 2
            else:
                i = j  # a lifetime or label: its name lexes as an identifier
        elif word := IDENTIFIER.match(text, i):
            tokens.append(("ident", word.group(), line))
            i = word.end()
        elif number := NUMBER.match(text, i):
            i = number.end()
        else:
            tokens.append(("punct", c, line))
            i += 1
    return tokens


def bracket_pairs(tokens):
    pairs, stack = {}, []
    for index, (kind, value, _) in enumerate(tokens):
        if kind != "punct":
            continue
        if value in "([{":
            stack.append(index)
        elif value in ")]}" and stack:
            pairs[stack.pop()] = index
    return pairs


def arguments(values):
    """Split `( a, b(c, d) )` token values into top-level arguments."""
    parts, current, depth = [], [], 0
    for value in values[1:-1]:
        if value == "," and depth == 0:
            parts.append(current)
            current = []
            continue
        if value in "([":
            depth += 1
        elif value in ")]":
            depth -= 1
        current.append(value)
    if current:
        parts.append(current)
    return parts


def requires_test(predicate):
    """Whether a cfg predicate holds only in a test build, for a TEST_FEATURES feature too."""
    if predicate == ["test"]:
        return True
    if predicate[:2] == ["feature", "="] and len(predicate) == 3:
        return predicate[2] in TEST_FEATURES
    if predicate[:1] == ["all"]:
        return any(requires_test(part) for part in arguments(predicate[1:]))
    if predicate[:1] == ["any"]:
        parts = arguments(predicate[1:])
        return bool(parts) and all(requires_test(part) for part in parts)
    return False


def is_cfg_test(attribute):
    values = [value for _, value, _ in attribute]
    return values[:1] == ["cfg"] and requires_test(values[2:-1])


def path_attribute(attributes):
    for attribute in attributes:
        if [value for _, value, _ in attribute[:2]] == ["path", "="] and len(attribute) > 2:
            return attribute[2][1]
    return None


def item_end(tokens, pairs, start):
    """Index of the last token of the item, statement, or field that begins at `start`.

    A comma ends a field or an enum variant, but not the item whose header holds it: generic
    arguments and `where` bounds carry their own commas, as `-> Result<u64, WriteError>` does.
    Angle brackets are counted for that alone, so an unbalanced `>` from `->`, or a `<` in a
    statement's expression, cannot push the count below zero or past the item's `{` or `;`.
    """
    j, angles, bounds = start, 0, False
    while j < len(tokens):
        kind, value, _ = tokens[j]
        if kind == "ident" and value == "where":
            bounds = True
        elif kind == "punct":
            if value in "([":
                j = pairs.get(j, j)
            elif value == "{":
                return pairs.get(j, j)
            elif value == ";":
                return j
            elif value == "," and not angles and not bounds:
                return j
            elif value == "<":
                angles += 1
            elif value == ">":
                angles = max(angles - 1, 0)
            elif value in ")]}":
                return j - 1
        j += 1
    return len(tokens) - 1


def scan(text):
    """Test-only line spans, out-of-line module declarations, and an inner `#![cfg(test)]`."""
    tokens = lex(text)
    pairs = bracket_pairs(tokens)
    spans, declarations = [], []
    whole_file = False
    inline = []  # open inline modules as (closing index, name)
    pending = []  # outer attributes waiting for their item, as (line, tokens)
    item_attributes, item_start, item_last = [], 0, -1
    seen_item = False
    i = 0
    while i < len(tokens):
        while inline and i > inline[-1][0]:
            inline.pop()
        kind, value, line = tokens[i]
        if kind == "punct" and value == "#":
            j = i + 1
            inner = j < len(tokens) and tokens[j][1] == "!"
            j += inner
            if j < len(tokens) and tokens[j][1] == "[" and j in pairs:
                attribute = tokens[j + 1 : pairs[j]]
                if inner and not seen_item and is_cfg_test(attribute):
                    whole_file = True
                elif not inner:
                    pending.append((line, attribute))
                i = pairs[j] + 1
                continue
        seen_item = True
        if pending:
            item_attributes = [attribute for _, attribute in pending]
            item_start, item_last = i, item_end(tokens, pairs, i)
            if any(is_cfg_test(attribute) for attribute in item_attributes):
                spans.append((pending[0][0], tokens[item_last][2]))
            pending = []
        elif i > item_last:
            item_attributes = []
        if kind == "ident" and value == "mod" and i + 2 < len(tokens):
            name, after = tokens[i + 1], tokens[i + 2][1]
            if name[0] == "ident" and after == ";":
                heads_item = i == item_start or (
                    tokens[item_start][1] == "pub"
                    and (i == item_start + 1 or pairs.get(item_start + 1) == i - 1)
                )
                declarations.append(
                    {
                        "name": name[1].removeprefix("r#"),
                        "line": line,
                        "path": path_attribute(item_attributes) if heads_item else None,
                        "inline": [module for _, module in inline],
                    }
                )
            elif name[0] == "ident" and after == "{" and i + 2 in pairs:
                inline.append((pairs[i + 2], name[1].removeprefix("r#")))
        i += 1
    return spans, declarations, whole_file


def within(line, spans):
    return any(start <= line <= end for start, end in spans)


def crate_roots(root):
    """Every compilation root under crates/, with the scope its code belongs to."""
    roots = []
    for crate in sorted((root / "crates").iterdir()):
        if not (crate / "Cargo.toml").is_file():
            continue
        for name in ("src/lib.rs", "src/main.rs"):
            roots.append((crate / name, "production"))
        roots += [(path, "production") for path in sorted(crate.glob("src/bin/*.rs"))]
        roots += [(path, "production") for path in sorted(crate.glob("src/bin/*/main.rs"))]
        roots.append((crate / "build.rs", "build"))
        for directory, scope in (("examples", "example"), ("tests", "test"), ("benches", "test")):
            roots += [(path, scope) for path in sorted(crate.glob(f"{directory}/*.rs"))]
            roots += [(path, scope) for path in sorted(crate.glob(f"{directory}/*/main.rs"))]
    return [(path, scope) for path, scope in roots if path.is_file()]


def resolve(parent, mod_rs, declaration):
    """The file an out-of-line `mod` declaration loads, and whether it acts as a mod.rs file."""
    base = parent.parent if mod_rs else parent.parent / parent.stem
    for module in declaration["inline"]:
        base = base / module
    if declaration["path"]:
        directory = base if declaration["inline"] else parent.parent
        return Path(os.path.normpath(directory / declaration["path"])), True
    for candidate in (base / f"{declaration['name']}.rs", base / declaration["name"] / "mod.rs"):
        if candidate.is_file():
            return candidate, candidate.name == "mod.rs"
    return None, False


def named_like_test(relative):
    parts = relative.split("/")
    return "tests" in parts[:-1] or parts[-1] == "tests.rs" or parts[-1].endswith("_tests.rs")


def classify(root):
    """Scope of every reached file, its test-only spans, and the files no root reaches."""
    rank = {"production": 0, "build": 1, "example": 2, "test": 3}
    scopes, spans = {}, {}
    queue = [(path, scope, True) for path, scope in crate_roots(root)]
    unresolved = []
    while queue:
        path, scope, mod_rs = queue.pop()
        relative = path.relative_to(root).as_posix()
        if named_like_test(relative):
            scope = "test"
        if relative in scopes and rank[scopes[relative]] <= rank[scope]:
            continue
        if not path.is_file():
            unresolved.append(relative)
            continue
        file_spans, declarations, whole_file = scan(path.read_text(encoding="utf-8"))
        if whole_file:
            scope = "test"
        scopes[relative] = scope
        spans[relative] = file_spans
        for declaration in declarations:
            child, child_mod_rs = resolve(path, mod_rs, declaration)
            if child is None:
                unresolved.append(f"{relative}:{declaration['line']} mod {declaration['name']}")
                continue
            child_scope = "test" if within(declaration["line"], file_spans) else scope
            queue.append((child, child_scope, child_mod_rs))
    unreached = []
    for path in sorted((root / "crates").rglob("*.rs")):
        relative = path.relative_to(root).as_posix()
        if relative not in scopes and "/target/" not in relative:
            unreached.append(relative)
            scopes[relative] = "test" if named_like_test(relative) else "production"
            spans[relative] = scan(path.read_text(encoding="utf-8"))[0]
    return scopes, spans, unreached, unresolved


def area(relative):
    parts = relative.split("/")
    crate = parts[1]
    if parts[2] == "src" and len(parts) > 4 and parts[3] == "domain":
        return f"{crate}/domain/{parts[4].removesuffix('.rs')}"
    if parts[2] == "src":
        return f"{crate}/{parts[3].removesuffix('.rs')}"
    if parts[2] == "build.rs":
        return f"{crate}/build.rs"
    return f"{crate}/{parts[2]}"


def is_closure(space):
    return space["kind"] == "function" and space["name"] == "<anonymous>"


def cyclomatic(space):
    return round(space["metrics"]["cyclomatic"]["sum"])


def folded(space):
    """Complexity of a function with its closures and without nested named items.

    Returns (complexity, own complexity, closures, excluded line spans).
    """
    own = cyclomatic(space) - sum(cyclomatic(child) for child in space["spaces"])
    total, closures, excluded = own, 0, []
    for child in space["spaces"]:
        if is_closure(child):
            child_total, _, child_closures, child_excluded = folded(child)
            total += child_total
            closures += 1 + child_closures
            excluded += child_excluded
        else:
            excluded.append((child["start_line"], child["end_line"]))
    return total, own, closures, excluded


def functions(unit):
    """Each named function (methods as `Type::name`) and each closure outside any function."""
    found = []

    def visit(space, prefix, in_function):
        for child in space["spaces"]:
            if child["kind"] == "impl":
                visit(child, f"{child['name']}::", in_function)
            elif child["kind"] == "trait":
                visit(child, f"{child['name']}::", in_function)
            elif is_closure(child) and in_function:
                visit(child, prefix, True)
            elif child["kind"] == "function":
                name = "<closure>" if is_closure(child) else prefix + child["name"]
                found.append((name, child))
                visit(child, f"{name}::", True)
            else:
                visit(child, prefix, in_function)

    visit(unit, "", False)
    return found


def read_lcov(path, root):
    """Execution count per (workspace-relative file, line), from an lcov file."""
    counts, current, cache = {}, None, {}
    with open(path, encoding="utf-8") as lcov:
        for record in lcov:
            record = record.rstrip("\n")
            if record.startswith("SF:"):
                current = workspace_path(record[3:], root, cache)
                if current is not None:
                    counts.setdefault(current, {})
            elif record.startswith("DA:") and current is not None:
                line, count = (int(field) for field in record[3:].split(",")[:2])
                lines = counts[current]
                lines[line] = lines.get(line, 0) + count
            elif record == "end_of_record":
                current = None
    return counts


def workspace_path(source, root, cache):
    """Map a coverage path from any checkout of this workspace onto this one."""
    if source not in cache:
        parts = Path(os.path.normpath(source)).parts
        cache[source] = next(
            (
                Path(*parts[k:]).as_posix()
                for k in range(len(parts))
                if parts[k] == "crates" and (root / Path(*parts[k:])).is_file()
            ),
            None,
        )
    return cache[source]


def crap(complexity, coverage):
    return complexity**2 * (1 - coverage) ** 3 + complexity


def measure(root, lcov, complexity_path):
    scopes, spans, unreached, unresolved = classify(root)
    counts = read_lcov(lcov, root) if lcov else {}
    entries = []
    with open(complexity_path, encoding="utf-8") as complexity:
        units = [json.loads(line) for line in complexity if line.strip()]
    for unit in sorted(units, key=lambda unit: unit["name"]):
        relative = Path(os.path.normpath(unit["name"])).as_posix()
        file_scope = scopes.get(relative, "production")
        file_counts = counts.get(relative, {})
        numbers = sorted(file_counts)
        for name, space in functions(unit):
            start, end = space["start_line"], space["end_line"]
            comp, own, closures, excluded = folded(space)
            lines = [
                file_counts[line]
                for line in numbers[bisect_left(numbers, start) : bisect_right(numbers, end)]
                if not within(line, excluded)
            ]
            covered = sum(1 for count in lines if count > 0)
            coverage = covered / len(lines) if lines else 0.0
            scope = "test" if within(start, spans.get(relative, [])) else file_scope
            entries.append(
                {
                    "crate": relative.split("/")[1],
                    "file": relative,
                    "line": start,
                    "end_line": end,
                    "name": name,
                    "scope": scope,
                    "area": area(relative),
                    "complexity": comp,
                    "complexity_own": own,
                    "closures": closures,
                    "lines_instrumented": len(lines),
                    "lines_covered": covered,
                    "coverage": coverage,
                    "crap": crap(comp, coverage),
                }
            )
    missing = {e["file"] for e in entries if e["scope"] in GATED and e["file"] not in counts}
    details = {"unreached": unreached, "unresolved": unresolved, "uncovered_files": sorted(missing)}
    return entries, details


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(diff):
    """New-side line numbers per workspace-relative file, from a unified diff.

    A hunk that only deletes lines marks the line it follows, so the function it sits in counts
    as changed.
    """
    changed, current = {}, None
    for record in diff.splitlines():
        if record.startswith("+++ "):
            target = record[4:].split("\t")[0]
            current = None if target == "/dev/null" else target.removeprefix("b/")
        elif current is not None and (hunk := HUNK.match(record)):
            start, count = int(hunk.group(1)), int(hunk.group(2) or 1)
            lines = range(start, start + count) if count else (max(start, 1),)
            changed.setdefault(current, set()).update(lines)
    return changed


def touched(entry, lines):
    """Whether any changed line falls in the function's span."""
    return any(entry["line"] <= line <= entry["end_line"] for line in lines)


def check_static(entries, changed, limit):
    """In-scope functions the diff touches, and those of them over the complexity limit."""
    checked = [
        entry
        for entry in entries
        if entry["scope"] in GATED and touched(entry, changed.get(entry["file"], ()))
    ]
    over = [entry for entry in checked if entry["complexity"] > limit]
    return checked, over


def run_static(root, complexity_path, diff_path, limit):
    entries, _ = measure(root, None, complexity_path)
    changed = changed_lines(Path(diff_path).read_text(encoding="utf-8"))
    checked, over = check_static(entries, changed, limit)
    for entry in over:
        print(
            f"{entry['file']}:{entry['line']} {entry['name']} has complexity "
            f"{entry['complexity']} (limit {limit})",
            file=sys.stderr,
        )
    print(
        f"{len(checked)} changed in-scope functions checked; "
        f"{len(over)} over complexity {limit}"
    )
    if over:
        sys.exit(1)


def percent(value):
    return f"{100 * value:.1f}%"


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def distribution(entries):
    edges = (0,) + CRAP_BUCKETS
    rows = []
    for low, high in zip(edges, CRAP_BUCKETS + (None,)):
        label = f"{low} to <{high}" if high else f">= {low}"
        count = sum(1 for e in entries if e["crap"] >= low and (high is None or e["crap"] < high))
        rows.append((label, count))
    return rows


def offender_rows(offenders, limit):
    return [
        (
            index + 1,
            f"{e['crap']:.1f}",
            e["complexity"],
            percent(e["coverage"]) if e["lines_instrumented"] else "none",
            f"`{e['name']}`",
            f"`{e['file']}:{e['line']}`",
            "split" if e["complexity"] >= limit else "cover",
        )
        for index, e in enumerate(offenders)
    ]


def by_score(entry):
    return (-entry["crap"], entry["file"], entry["line"])


def render(entries, details, limit, revision):
    gated = [e for e in entries if e["scope"] in GATED]
    tests = [e for e in entries if e["scope"] == "test"]
    offenders = sorted((e for e in gated if e["crap"] >= limit), key=by_score)
    split = [e for e in offenders if e["complexity"] >= limit]
    lines = [
        "# CRAP report",
        "",
        f"Revision {revision}. CRAP = comp^2 x (1 - cov)^3 + comp; the rule is CRAP < {limit}",
        "for every production, build-script, and example function. `split` rows have complexity of",
        "at least the limit and fail even when fully covered; `cover` rows pass once tests run",
        "enough of their lines.",
        "",
        "## Totals",
        "",
    ]
    total_rows = []
    for scope in GATED + ("test",):
        scoped = [e for e in entries if e["scope"] == scope]
        bad = [e for e in scoped if e["crap"] >= limit]
        instrumented = sum(e["lines_instrumented"] for e in scoped)
        covered = sum(e["lines_covered"] for e in scoped)
        total_rows.append(
            (
                scope + (" (information only)" if scope == "test" else ""),
                len(scoped),
                len(bad),
                sum(1 for e in bad if e["complexity"] >= limit),
                sum(1 for e in bad if e["complexity"] < limit),
                percent(covered / instrumented) if instrumented else "none",
            )
        )
    lines += table(
        ("Scope", "Functions", f"CRAP >= {limit}", "Must split", "Under-covered", "Line coverage"),
        total_rows,
    )
    lines += [
        "",
        f"In scope: {len(gated)} functions, {len(offenders)} at CRAP >= {limit}: {len(split)} with",
        f"complexity >= {limit} (must split) and {len(offenders) - len(split)} under-covered.",
        "",
        "## Distribution",
        "",
    ]
    rows = [
        (label, count, test_count)
        for (label, count), (_, test_count) in zip(distribution(gated), distribution(tests))
    ]
    lines += table(("CRAP", "In scope", "Tests"), rows)
    lines += ["", f"## Offenders in scope ({len(offenders)})", ""]
    production = [e for e in offenders if e["scope"] != "example"]
    examples = [e for e in offenders if e["scope"] == "example"]
    header = ("#", "CRAP", "Comp", "Coverage", "Function", "Location", "Fix")
    lines += table(header, offender_rows(production, limit)) if production else ["None."]
    lines += ["", f"### Examples ({len(examples)})", ""]
    lines += table(header, offender_rows(examples, limit)) if examples else ["None."]
    lines += ["", "## By area", ""]
    areas = {}
    for e in gated:
        areas.setdefault(e["area"], []).append(e)
    area_rows = []
    for name, members in sorted(areas.items()):
        bad = [e for e in members if e["crap"] >= limit]
        instrumented = sum(e["lines_instrumented"] for e in members)
        covered = sum(e["lines_covered"] for e in members)
        area_rows.append(
            (
                name,
                len(members),
                len(bad),
                sum(1 for e in bad if e["complexity"] >= limit),
                sum(1 for e in bad if e["complexity"] < limit),
                f"{max(e['crap'] for e in members):.1f}",
                percent(covered / instrumented) if instrumented else "none",
            )
        )
    area_rows.sort(key=lambda row: (-row[2], row[0]))
    area_header = ("Area", "Functions", f">= {limit}", "Split", "Cover", "Max CRAP", "Coverage")
    lines += table(area_header, area_rows)
    test_offenders = sorted((e for e in tests if e["crap"] >= limit), key=by_score)
    lines += ["", f"## Test code (information only): {len(test_offenders)} at CRAP >= {limit}", ""]
    shown = offender_rows(test_offenders[:30], limit)
    lines += table(header, shown) if shown else ["None."]
    if len(test_offenders) > 30:
        lines += ["", f"The other {len(test_offenders) - 30} are in report.json."]
    uninstrumented = [e for e in gated if not e["lines_instrumented"]]
    lines += [
        "",
        "## Measurement notes",
        "",
        f"- {len(uninstrumented)} in-scope function(s) without instrumented lines count as",
        "  uncovered, including code compiled out on this platform such as `#[cfg(not(unix))]`.",
        "- Closures count towards the enclosing function's complexity and coverage; nested named",
        "  functions are reported on their own.",
        "- Complexity counts `if`, `for`, `while`, `loop`, `?`, `&&`, `||`, and each match arm,",
        "  including keywords inside macro calls such as `format!` and Maud's `@if`/`@for`.",
        "- Functions generated by `macro_rules!` or derives are not scored.",
    ]
    for label, items in (
        ("Files no crate root reaches (scope guessed from the path)", details["unreached"]),
        ("Module declarations that did not resolve", details["unresolved"]),
        ("In-scope files without coverage data", details["uncovered_files"]),
    ):
        if items:
            lines += [f"- {label}: " + ", ".join(f"`{item}`" for item in items)]
    return "\n".join(lines) + "\n", offenders


def inline_test_modules(text):
    """Lines of inline `mod name { .. }` items under a test-only predicate."""
    tokens = lex(text)
    spans = scan(text)[0]
    return [
        line
        for i, (kind, value, line) in enumerate(tokens[:-2])
        if kind == "ident"
        and value == "mod"
        and tokens[i + 1][0] == "ident"
        and tokens[i + 2][1] == "{"
        and within(line, spans)
    ]


def layout_problems(root):
    """Where test code sits against the layout rule; an empty list when it holds."""
    scopes, _, unreached, unresolved = classify(root)
    problems = [f"no crate root reaches {relative}" for relative in unreached]
    problems += [f"module declaration does not resolve: {item}" for item in unresolved]
    for relative, scope in sorted(scopes.items()):
        parts = relative.split("/")
        if len(parts) < 4 or parts[0] != "crates" or parts[2] != "src":
            continue
        if scope == "test":
            problems.append(f"test code in src/: {relative} belongs in tests/internal/")
            continue
        text = (root / relative).read_text(encoding="utf-8")
        for line in inline_test_modules(text):
            problems.append(f"inline test module at {relative}:{line}: move it to tests/internal/")
        # Release packages build without tests/ folders (nix/packages.nix), so only test builds
        # may load a file from one.
        spans, declarations, _ = scan(text)
        for declaration in declarations:
            path = declaration["path"]
            if path and "tests" in Path(path).parts and not within(declaration["line"], spans):
                problems.append(f"{relative}:{declaration['line']} loads {path} outside cfg(test)")
    for path in sorted((root / "crates").glob("*/src/**/tests/**/*")):
        relative = str(path.relative_to(root))
        if path.is_file() and scopes.get(relative) != "test":
            problems.append(f"{relative} sits in a tests/ folder under src/")
    for path in sorted((root / "crates").glob("*/tests/internal/main.rs")):
        problems.append(f"{path.relative_to(root)} would make cargo build tests/internal as a test")
    # proptest's default seed location for a file loaded through #[path] recreates a tests/ folder
    # under src/, so each property module names its own.
    for path in sorted((root / "crates").glob("*/tests/internal/**/*.rs")):
        text = path.read_text(encoding="utf-8")
        if ("proptest!" in text or "prop_state_machine!" in text) and (
            "failure_persistence" not in text
        ):
            problems.append(f"{path.relative_to(root)} has properties without failure_persistence")
    return problems


def check_layout(root):
    problems = layout_problems(root)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print("See docs/quality.md, Where tests go.", file=sys.stderr)
        sys.exit(1)
    print("Test layout holds: no test code in any crate's src/.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lcov", help="lcov coverage of the workspace tests")
    parser.add_argument("--complexity", help="rust-code-analysis JSON lines")
    parser.add_argument("--out", help="directory for report.json and report.md")
    parser.add_argument(
        "--max", type=float, help="exit 1 when an in-scope function scores this or more"
    )
    parser.add_argument("--revision", default="unknown", help="revision named in the report")
    parser.add_argument("--root", default=".", help="the workspace root")
    parser.add_argument(
        "--check-layout", action="store_true", help="check where test code lives, then exit"
    )
    parser.add_argument(
        "--static",
        action="store_true",
        help="check only the complexity of the functions --changed touches, without coverage",
    )
    parser.add_argument("--changed", help="unified diff of the change, for --static")
    parser.add_argument(
        "--max-complexity", type=int, default=19, help="highest complexity --static allows"
    )
    options = parser.parse_args()

    root = Path(options.root).resolve()
    if options.check_layout:
        check_layout(root)
        return
    if options.static:
        if not (options.complexity and options.changed):
            parser.error("--static needs --complexity and --changed")
        run_static(root, options.complexity, options.changed, options.max_complexity)
        return
    if not (options.lcov and options.complexity and options.out):
        parser.error("--lcov, --complexity, and --out are required unless --check-layout is given")
    limit = options.max if options.max is not None else 20
    limit = int(limit) if float(limit).is_integer() else limit
    entries, details = measure(root, options.lcov, options.complexity)
    markdown, offenders = render(entries, details, limit, options.revision)
    out = Path(options.out)
    out.mkdir(parents=True, exist_ok=True)
    report = {
        "revision": options.revision,
        "limit": limit,
        "formula": "complexity^2 * (1 - coverage)^3 + complexity",
        "functions": entries,
        **details,
    }
    for entry in entries:
        entry["coverage"] = round(entry["coverage"], 4)
        entry["crap"] = round(entry["crap"], 2)
    (out / "report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    (out / "report.md").write_text(markdown, encoding="utf-8")
    print(f"{len(offenders)} in-scope functions at CRAP >= {limit}; see {out}/report.md")
    if options.max is not None and offenders:
        sys.exit(1)


if __name__ == "__main__":
    main()
