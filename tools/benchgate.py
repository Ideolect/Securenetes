#!/usr/bin/env python3
"""Benchmark regression gate (W0).

Usage: benchgate.py BASE.txt HEAD.txt [ZEROALLOC.txt] [COMPARE.txt]

Fails (exit 1) when:

  - any benchmark regresses by more than 20% in ns/op, or
  - a benchmark listed in ZEROALLOC.txt has any allocation in the head run, or
  - a benchmark present in the base run is missing from the head run.

With COMPARE.txt (benchstat's two-file output) a regression counts only when
it is also statistically significant there (delta over +20% with p < 0.05 in
the sec/op sections): a median swing inside runner noise — benchstat's "~" —
never fails the gate. Without COMPARE.txt the median rule above applies
alone, which is the strict local check (and what the slowed-benchmark demo
uses).

  A base run with no benchmarks at all (the first run that introduces them)
  establishes the baseline instead of failing; zero-alloc checks still apply.

New benchmarks in the head run are reported but never fail the gate.
ZEROALLOC.txt lists benchmark names (comments with '#' allowed); it is empty
until a path is marked // zero-alloc (M4 introduces the first markers).
"""

import re
import statistics
import sys

LINE = re.compile(
    r"^(Benchmark\S+?)(?:-\d+)?\s+(\d+)\s+([\d.]+)\s+ns/op"
    r"(?:\s+([\d.]+)\s+B/op)?(?:\s+([\d.]+)\s+allocs/op)?\s*$"
)
MAX_REGRESSION = 1.20
MAX_DELTA_PCT = 20.0
MAX_P = 0.05

COMPARE_LINE = re.compile(r"^(\S+?)(?:-\d+)?\s+.*?\s([+-]?\d+(?:\.\d+)?%|~)\s*\(p=([\d.]+)")


def parse(path):
    """benchmark name -> {"ns": [samples], "allocs": [samples]}"""
    benches = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE.match(line.strip())
            if not m:
                continue
            name, _count, ns, _bop, allocs = m.groups()
            entry = benches.setdefault(name, {"ns": [], "allocs": []})
            entry["ns"].append(float(ns))
            if allocs is not None:
                entry["allocs"].append(float(allocs))
    return benches


def parse_compare(path):
    """benchstat two-file output -> {BenchmarkName: (delta_pct or None, p)} from the sec/op sections.

    benchstat prints "~" instead of a delta when the change is not significant; those entries map to
    (None, p) and can never fail the gate.
    """
    out = {}
    section = None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if "vs base" in line and "allocs/op" in line:
                section = "allocs"
                continue
            if "vs base" in line and "sec/op" in line:
                section = "sec"
                continue
            if "vs base" in line and "B/op" in line:
                section = "bop"
                continue
            if section != "sec":
                continue
            m = COMPARE_LINE.match(line)
            if not m:
                continue
            name, delta, p = m.groups()
            if name == "geomean":
                continue
            out["Benchmark" + name] = (None if delta == "~" else float(delta.rstrip("%")), float(p))
    return out


def read_zeroalloc(path):
    names = []
    if not path:
        return names
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            name = line.split("#", 1)[0].strip()
            if name:
                names.append(name)
    return names


def main(argv):
    if len(argv) < 3:
        print("usage: benchgate.py BASE.txt HEAD.txt [ZEROALLOC.txt] [COMPARE.txt]", file=sys.stderr)
        return 2
    base = parse(argv[1])
    head = parse(argv[2])
    zeroalloc = read_zeroalloc(argv[3] if len(argv) > 3 else None)
    compare = parse_compare(argv[4]) or None if len(argv) > 4 else None
    if not head:
        print("FAIL: head bench output missing or empty (head=0 benchmarks)")
        return 1
    if not base:
        # First run that introduces benchmarks: the base has none to regress
        # against, so this run establishes the baseline. Zero-alloc paths
        # below are still enforced on the head run.
        print("baseline established: base run had no benchmarks, head run has %d" % len(head))

    failures = []
    for name in sorted(base):
        if name not in head:
            failures.append("%s: present in base run, missing in head run" % name)
            continue
        if compare is not None and name in compare:
            delta, p = compare[name]
            if delta is not None and delta > MAX_DELTA_PCT and p < MAX_P:
                failures.append(
                    "%s: ns/op regressed %.1f%% with benchstat p=%.3f (gate: over +20%% and p < %.2f)"
                    % (name, delta, p, MAX_P)
                )
            continue
        b_ns = statistics.median(base[name]["ns"])
        h_ns = statistics.median(head[name]["ns"])
        if h_ns > b_ns * MAX_REGRESSION:
            failures.append(
                "%s: ns/op regressed %.1f%% (base %.0f -> head %.0f, gate +20%%)"
                % (name, (h_ns / b_ns - 1.0) * 100.0, b_ns, h_ns)
            )

    for name in zeroalloc:
        entry = head.get(name)
        if entry is None:
            failures.append("%s: zero-alloc benchmark missing from head run" % name)
            continue
        if not entry["allocs"]:
            failures.append("%s: zero-alloc benchmark ran without -benchmem, allocations unverifiable" % name)
            continue
        h_allocs = statistics.median(entry["allocs"])
        if h_allocs != 0:
            failures.append("%s: zero-alloc path now allocates (%.0f allocs/op)" % (name, h_allocs))

    new = sorted(set(head) - set(base))
    for name in new:
        print("new benchmark (not gated): %s" % name)
    if failures:
        for line in failures:
            print("FAIL:", line)
        return 1
    mode = "benchstat-significant" if compare is not None else "median"
    print(
        "PASS: %d benchmarks compared (%s), none regressed over 20%% ns/op, %d zero-alloc paths clean"
        % (len(base), mode, len(zeroalloc))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
