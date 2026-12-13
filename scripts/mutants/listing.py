"""`list`: every mutant cargo-mutants generates, with the fields the later steps need."""

import json
import os
import subprocess

from common import ROOT, Stop, crap, log


def location(span):
    return [
        span["start"]["line"],
        span["start"]["column"],
        span["end"]["line"],
        span["end"]["column"],
    ]


def description(name):
    """The mutation without its `file:line:col: ` prefix."""
    return name.split(": ", 1)[1]


def list_mutants(work):
    log("listing mutants with cargo mutants --list --json --workspace")
    output = subprocess.run(
        ["cargo", "mutants", "--list", "--json", "--workspace"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    listed = json.loads(output)
    if listed and "name" not in listed[0]:
        text_names = subprocess.run(
            ["cargo", "mutants", "--list", "--workspace"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        if len(text_names) != len(listed):
            raise Stop(
                f"mutant list length mismatch: {len(text_names)} text vs {len(listed)} json"
            )
        for item, name in zip(listed, text_names):
            item["name"] = name

    # cargo-mutants skips `#[cfg(test)]` items, but not items under a wider predicate such as
    # `#[cfg(all(test, unix))]` or `#[cfg(any(test, feature = "test-support"))]`; the CRAP
    # report's test-code rules catch those too, so both gates measure the same code.
    scopes, test_spans = crap.classify(ROOT)[:2]
    mutants, test_only = [], []
    for mutant in listed:
        span = location(mutant["span"])
        relative = mutant["file"]
        # A module behind such a predicate is reported through its `#[path]`, as in
        # `crates/c/src/../tests/internal/x.rs`; the CRAP report keys files by normalised paths.
        normalised = os.path.normpath(relative)
        if scopes.get(normalised) == "test" or any(
            start <= span[0] and span[2] <= end for start, end in test_spans.get(normalised, [])
        ):
            test_only.append(mutant["name"])
            continue
        function = mutant.get("function") or {}
        mutants.append(
            {
                "name": mutant["name"],
                "file": relative,
                "crate": relative.split("/")[1],
                "package": mutant["package"],
                "area": crap.area(relative),
                "genre": mutant["genre"],
                "replacement": mutant["replacement"],
                "span": span,
                "function": function.get("function_name"),
                "function_span": location(function["span"]) if function else None,
            }
        )
    names = [mutant["name"] for mutant in mutants]
    if len(set(names)) != len(names):
        raise Stop("cargo-mutants listed two mutants with the same name")
    work.write(
        "mutants.json",
        {"code": work.code, "commit": work.commit, "mutants": mutants, "test_only": test_only},
    )
    log(f"{len(mutants)} mutants; {len(test_only)} more are in test-only code and skipped")
