#!/usr/bin/env python3
"""`declassify` call sites, by enclosing function.

    tools/declassify-sites.py [EXECUTED]

Prints `<file> <fn> <sites>` for each function under src/ that calls
`declassify` (as `platform::ct::declassify` or `Choice::declassify`),
outside platform/ct.rs, audit.rs and tests. With EXECUTED, the `file:line`
records of tools/ct-audit's debug run, prints instead `<file> <fn>` for
each function whose sites ran.
"""

import os
import re
import sys
from collections import Counter

SITE = re.compile(r"\bdeclassify\(")
FN = re.compile(r'^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe|extern\s+"[^"]*")\s+)*fn\s+(\w+)')
SKIPPED = {"src/platform/ct.rs", "src/audit.rs"}


def sources():
    for root, _, files in os.walk("src"):
        for name in files:
            path = os.path.join(root, name)
            if name.endswith(".rs") and name != "tests.rs" and path not in SKIPPED:
                yield path


def enclosing(lines, index):
    """The innermost `fn` around line `index` (0-based): the nearest one above
    it that is indented less."""
    indent = len(lines[index]) - len(lines[index].lstrip())
    for line in reversed(lines[:index]):
        m = FN.match(line)
        if m and len(m.group(1)) < indent:
            return m.group(2)
    return "-"


def main():
    if len(sys.argv) > 1:
        cache, ran = {}, set()
        with open(sys.argv[1]) as f:
            for record in f.read().split():
                path, line = record.rsplit(":", 1)
                if path in SKIPPED:
                    continue
                if path not in cache:
                    with open(path) as source:
                        cache[path] = source.read().splitlines()
                ran.add(f"{path} {enclosing(cache[path], int(line) - 1)}")
        print("\n".join(sorted(ran)))
        return
    counts = Counter()
    for path in sources():
        with open(path) as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            if SITE.search(line) and not line.lstrip().startswith("//"):
                counts[f"{path} {enclosing(lines, i)}"] += 1
    for site in sorted(counts):
        print(f"{site} {counts[site]}")


if __name__ == "__main__":
    main()
