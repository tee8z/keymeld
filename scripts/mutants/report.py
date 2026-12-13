"""`report`: merge every shard's verdicts into mutants-report.md and report.json."""

import re
import time

from common import batch_records, log
from listing import description
from plan import CoverageIndex, Sources, covering_tests, select

VERDICTS = ("caught", "timeout", "unviable", "missed", "error", "pending")
# Public-facing code first: request handlers and pages, authentication, device request
# signing, the device, the secrets tool, then configuration parsing.
PRIORITY = (
    (
        "HTTP handlers and pages",
        lambda f: f.endswith("/http.rs")
        or "/src/web/" in f
        or f.startswith("crates/orch-webkit/src/"),
    ),
    (
        "Authentication",
        lambda f: f.startswith("crates/orch-auth/src/")
        or "/src/auth/" in f
        or f.endswith("/src/auth.rs"),
    ),
    ("Device request signing", lambda f: f == "crates/proto/src/signing.rs"),
    ("Device", lambda f: f.startswith("crates/device/")),
    ("Secrets", lambda f: f.startswith("crates/secrets/")),
    ("Configuration", lambda f: re.search(r"/config(\.rs|/)", f) is not None),
)


def priority(relative):
    for rank, (_, matches) in enumerate(PRIORITY):
        if matches(relative):
            return rank
    return len(PRIORITY)


def group_name(rank):
    return PRIORITY[rank][0] if rank < len(PRIORITY) else "Everything else"


def merged_verdicts(work, crates=None, files=None):
    """The selected mutants, {mutant: verdict}, and the batch records that tested any of them.

    A verdict comes from whichever batch decided the mutant, in any plan of this code version,
    so the shards of every host and round merge. An undecided mutant that no test executes is
    MISSED (uncovered) until its build decides it; the rest are pending, or errors to retest.
    """
    selected = select(work.read("mutants.json")["mutants"], crates, files)
    verdicts = {mutant["name"]: {"verdict": "pending"} for mutant in selected}
    records = [
        record
        for record in batch_records(work)
        if not verdicts.keys().isdisjoint(record["verdicts"])
    ]
    rank = {"pending": 0, "survived": 1, "error": 2}  # anything else is a decided verdict
    for record in records:
        for name, verdict in record["verdicts"].items():
            if name in verdicts and rank.get(verdict["verdict"], 3) >= rank.get(
                verdicts[name]["verdict"], 3
            ):
                verdicts[name] = verdict
    index, sources = CoverageIndex(work.read("coverage.json")), Sources()
    for mutant in selected:
        verdict = verdicts[mutant["name"]]
        if verdict["verdict"] == "survived":
            # It passed the tests it ran so far; the next round runs the rest.
            verdicts[mutant["name"]] = {"verdict": "pending", "passed": len(verdict["passed"])}
        elif verdict["verdict"] == "pending" and not covering_tests(mutant, index, sources):
            verdicts[mutant["name"]] = {"verdict": "missed", "uncovered": True}
    return selected, verdicts, records


def write_report(work, crates=None, files=None):
    selected, verdicts, batches = merged_verdicts(work, crates, files)
    coverage = work.read("coverage.json")
    verify = work.read("verify.json") if work.path("verify.json").is_file() else None
    if verify:
        names = set(verdicts)
        verify = {"mutants": [entry for entry in verify["mutants"] if entry["name"] in names]}

    rows = [
        {
            "name": mutant["name"],
            "file": mutant["file"],
            "line": mutant["span"][0],
            "column": mutant["span"][1],
            "function": mutant["function"],
            "mutation": description(mutant["name"]),
            "crate": mutant["crate"],
            "area": mutant["area"],
            **verdicts[mutant["name"]],
        }
        for mutant in selected
    ]
    totals = {verdict: 0 for verdict in VERDICTS}
    for row in rows:
        totals[row["verdict"]] += 1
    uncovered = sum(1 for row in rows if row.get("uncovered"))
    timing = timing_summary(batches, coverage, verify, rows)

    lines = [
        "# Mutation testing report",
        "",
        f"Commit `{work.commit[:12]}`, code `{work.code}`, written "
        f"{time.strftime('%Y-%m-%d %H:%M')}. Selection: {selection_text(crates, files)}.",
        "",
        "Every mutant must be caught before publishing; see `docs/quality.md#mutation-testing`.",
        "CAUGHT and TIMEOUT mutants failed a test. UNVIABLE mutants do not compile. MISSED",
        "mutants pass every test that executes them, or no test executes them at all.",
        "",
        "## Totals",
        "",
        *table(
            ("Verdict", "Mutants"),
            [
                ("Caught", totals["caught"]),
                ("Timeout", totals["timeout"]),
                ("Unviable", totals["unviable"]),
                ("Missed: tests pass", totals["missed"] - uncovered),
                ("Missed: no test executes it", uncovered),
                ("Error (rerun)", totals["error"]),
                ("Pending", totals["pending"]),
                ("**All**", len(rows)),
            ],
        ),
        "",
        timing["text"],
        "",
        "## Burn-down",
        "",
        "Remaining is MISSED plus errors and pending mutants. Areas are those of the CRAP report.",
        "",
        *table(("Crate", *BURN_DOWN), burn_down(rows, "crate")),
        "",
        *table(("Area", *BURN_DOWN), burn_down(rows, "area")),
        "",
        "## Missed mutants",
        "",
        "Public-facing code first. `uncovered` means no test executes the code at all.",
    ]
    missed = sorted(
        (row for row in rows if row["verdict"] == "missed"),
        key=lambda row: (priority(row["file"]), row["file"], row["line"], row["column"], row["name"]),
    )
    for rank in sorted({priority(row["file"]) for row in missed}):
        members = [row for row in missed if priority(row["file"]) == rank]
        lines += ["", f"### {group_name(rank)} ({len(members)})", ""]
        lines += table(
            ("Location", "Function", "Mutation", "Why"),
            [
                (
                    f"`{row['file']}:{row['line']}:{row['column']}`",
                    f"`{row['function']}`" if row["function"] else "(item)",
                    f"`{row['mutation']}`".replace("|", "\\|"),
                    "uncovered" if row.get("uncovered") else f"{row['tests']} tests pass",
                )
                for row in members
            ],
        )
    problems = [row for row in rows if row["verdict"] == "error"]
    if problems:
        lines += ["", "## Errors", "", "Rerun these; the harness could not decide them.", ""]
        lines += [f"- `{row['name']}`: {row.get('detail', '')}" for row in problems]
    if verify:
        lines += ["", *verify_section(verify)]
    lines.append("")

    (work.dir / "mutants-report.md").write_text("\n".join(lines), encoding="utf-8")
    work.write(
        "report.json",
        {
            "code": work.code,
            "commit": work.commit,
            "selection": {"crates": crates or [], "files": files or []},
            "totals": totals | {"uncovered": uncovered},
            "timing": timing,
            "crates": {
                row[0]: dict(zip(map(str.lower, BURN_DOWN), row[1:]))
                for row in burn_down(rows, "crate")
            },
            "areas": {
                row[0]: dict(zip(map(str.lower, BURN_DOWN), row[1:]))
                for row in burn_down(rows, "area")
            },
            "mutants": rows,
            "verify": verify,
        },
    )
    log(f"report written to {work.dir / 'mutants-report.md'}")
    return totals


def selection_text(crates, files):
    parts = []
    if crates:
        parts.append("crates " + ", ".join(crates))
    if files:
        parts.append("files " + ", ".join(files))
    return "; ".join(parts) or "the whole workspace"


BURN_DOWN = ("Mutants", "Caught", "Timeout", "Unviable", "Missed", "Remaining")


def burn_down(rows, key):
    """One row per value of `key` (crate or area), the most remaining work first."""
    groups = {}
    for row in rows:
        counts = groups.setdefault(row[key], {verdict: 0 for verdict in VERDICTS})
        counts[row["verdict"]] += 1
    result = []
    for name, counts in groups.items():
        remaining = counts["missed"] + counts["error"] + counts["pending"]
        result.append(
            (
                name,
                sum(counts.values()),
                counts["caught"],
                counts["timeout"],
                counts["unviable"],
                counts["missed"],
                remaining,
            )
        )
    result.sort(key=lambda row: (-row[6], row[0]))
    return result


def verdict_class(verdict):
    """The verify step's class for a harness verdict; None for errors and pending mutants."""
    if verdict["verdict"] == "missed":
        return "missed (uncovered)" if verdict.get("uncovered") else "missed (tested)"
    if verdict["verdict"] in ("caught", "timeout", "unviable"):
        return verdict["verdict"]
    return None


def timing_summary(batches, coverage, verify, rows):
    """Harness time spent, against cargo-mutants testing the same mutants one at a time.

    cargo-mutants' time per mutant depends on its verdict: nextest stops a caught mutant's run
    at the first failure, while a missed one runs the whole suite. So each verdict class takes
    the mean time of the verify step's real cargo-mutants runs in that class, or of all of them
    for a class without runs. Without any runs, every mutant takes a batch's mean build plus
    the baseline suite run.
    """
    if not batches:
        return {"text": ""}
    seconds = sum(record["seconds"] for record in batches)
    waited = sum(record.get("lock_wait_seconds", 0) for record in batches)
    builds = sum(record["builds"] for record in batches)
    build_seconds = sum(record["build_seconds"] for record in batches)
    tested = len({name for record in batches for name in record["verdicts"]})
    per_build = build_seconds / max(builds, 1)
    measured = {}
    for entry in (verify or {}).get("mutants", []):
        if entry.get("method") == "cargo-mutants":
            measured.setdefault(entry["harness"], []).append(entry["seconds"])
    runs = [value for values in measured.values() for value in values]
    if runs:
        fallback = sum(runs) / len(runs)
        basis = f"the per-verdict mean of {len(runs)} real cargo-mutants runs (verify)"
    else:
        fallback = per_build + coverage["wall_seconds"]
        basis = (
            f"a {per_build:.0f}s build plus the {coverage['wall_seconds']}s instrumented "
            "whole-suite run each"
        )
    means = {group: sum(values) / len(values) for group, values in measured.items()}
    individual = sum(means.get(verdict_class(row), fallback) for row in rows)
    text = (
        f"The harness tested {tested} mutants in {len(batches)} batch runs: "
        f"{seconds / 3600:.1f} h, of which {waited / 3600:.1f} h waiting for the host's build lock, "
        f"{builds} builds (mean {per_build:.0f}s). cargo-mutants testing "
        f"all {len(rows)} selected mutants one at a time, at {basis}, would take about "
        f"{individual / 3600:.1f} h."
    )
    return {
        "text": text,
        "batches": len(batches),
        "seconds": seconds,
        "lock_wait_seconds": waited,
        "builds": builds,
        "build_seconds": build_seconds,
        "mutants": tested,
        "one_at_a_time_mean_seconds": {group: round(mean) for group, mean in means.items()},
        "one_at_a_time_measured_runs": len(runs),
        "individual_estimate_seconds": round(individual),
    }


def verify_section(verify):
    lines = [
        "## Verification against cargo-mutants",
        "",
        "Real `cargo mutants` runs, one mutant at a time with the whole workspace's tests, on a",
        "sample of every verdict. A false kill is a mutant the harness called caught or timeout",
        "that cargo-mutants missed.",
        "",
    ]
    rows = {}
    for entry in verify["mutants"]:
        if "cargo_mutants" not in entry:
            continue
        key = (entry["harness"], entry["cargo_mutants"])
        rows[key] = rows.get(key, 0) + 1
    lines += table(
        ("Harness", "cargo-mutants", "Mutants", "Agreement"),
        [
            (harness, theirs, count, agreement(harness, theirs))
            for (harness, theirs), count in sorted(rows.items())
        ],
    )
    false_kills = [
        e
        for e in verify["mutants"]
        if agreement(e["harness"], e.get("cargo_mutants")) == "FALSE KILL"
    ]
    lines += ["", f"False kills: {len(false_kills)}."]
    for entry in false_kills:
        lines.append(f"- `{entry['name']}`")
    return lines


def agreement(harness, theirs):
    """How the harness's verdict compares with cargo-mutants' verdict for the same mutant.

    Both FALSE verdicts hide a mutant that needs a test: a false kill reports a missed mutant
    as caught, a false unviable reports it as not compiling.
    """
    detected = {"caught", "timeout"}
    if theirs is None:
        return "pending"
    if harness in detected:
        if theirs in detected:
            return "agree"
        return "FALSE KILL" if theirs == "missed" else "disagree"
    if harness == "unviable":
        if theirs == "unviable":
            return "agree"
        return "FALSE UNVIABLE" if theirs == "missed" else "disagree"
    # MISSED, with or without covering tests
    if theirs == "missed":
        return "agree"
    if theirs in detected:
        return "false miss"
    return "disagree"


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines
