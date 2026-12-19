#!/usr/bin/env python3
"""Staticcheck baseline gate (T79).

Usage: staticgate.py BASELINE.txt FINDINGS.txt

A finding line looks like:  path/file.go:12:34: message (CODE)
Its baseline key is:        path/file.go: message (CODE)
(line/column are ignored so unrelated edits do not churn the baseline.)

Fails (exit 1) on any finding that is not in the baseline. Baseline entries
that no longer occur only warn — removing them is a cleanup for a human.
Lines in the findings file that are not findings (tool download logs etc.)
are ignored; the caller must still fail on tool/build errors separately.
"""

import re
import sys

FINDING = re.compile(r"^(.+?\.go):\d+:\d+:\s+(.*)$")


def keys(path, findings=False):
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = FINDING.match(line)
            if m:
                out.append("%s: %s" % (m.group(1), m.group(2)))
            elif not findings:
                out.append(line)
            # In a findings file, non-finding lines are tool logs (downloads,
            # toolchain switches, the wrapper's exit-status line): ignored.
    return out


def main(argv):
    if len(argv) != 3:
        print("usage: staticgate.py BASELINE.txt FINDINGS.txt", file=sys.stderr)
        return 2
    base = keys(argv[1])
    finds = list(dict.fromkeys(keys(argv[2], findings=True)))
    base_set = set(base)
    find_set = set(finds)
    for stale in sorted(base_set - find_set):
        print("WARN baseline entry no longer reported (remove it): %s" % stale)
    new = [f for f in finds if f not in base_set]
    if new:
        for line in new:
            print("NEW FINDING (not in %s): %s" % (argv[1], line))
        return 1
    print("PASS: %d staticcheck findings, all in baseline (%d entries)" % (len(finds), len(base)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
