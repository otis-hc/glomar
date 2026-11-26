"""`declassify` call sites, by enclosing function, against ALLOW
(tools/allow/declassify.allow: `<file> <fn> <sites> <ct|-> <reason>`).

    python3 -I tools/gate declassify sites
    python3 -I tools/gate declassify check ALLOW
    python3 -I tools/gate declassify ran ALLOW EXECUTED

A site is a call of `declassify` (as `platform::ct::declassify` or
`Choice::declassify`) in src/, outside platform/ct.rs, audit/ and tests.
`sites` prints `<file> <fn> <sites>` for each function with one; `check`
fails unless ALLOW lists exactly those. EXECUTED holds the `file:line`
records of tools/ct-audit's debug run: `ran` fails unless the functions
whose sites ran are exactly ALLOW's `ct` rows.
"""

import argparse
import os
import re
import sys
from collections import Counter

SITE = re.compile(r"\bdeclassify\(")
FN = re.compile(r'^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe|extern\s+"[^"]*")\s+)*fn\s+(\w+)')


def skipped(path):
    return path == "src/platform/ct.rs" or path.startswith("src/audit/") \
        or os.path.basename(path) == "tests.rs"


def sources():
    for root, _, files in os.walk("src"):
        for name in files:
            path = os.path.join(root, name)
            if name.endswith(".rs") and not skipped(path):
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


def sites():
    """`<file> <fn>` -> number of sites."""
    counts = Counter()
    for path in sources():
        with open(path) as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            if SITE.search(line) and not line.lstrip().startswith("//"):
                counts[f"{path} {enclosing(lines, i)}"] += 1
    return counts


def ran(executed):
    """`<file> <fn>` of each function whose sites ran, from `file:line` records."""
    cache, found = {}, set()
    with open(executed) as f:
        for record in f.read().split():
            path, line = record.rsplit(":", 1)
            if skipped(path):
                continue
            if path not in cache:
                with open(path) as source:
                    cache[path] = source.read().splitlines()
            found.add(f"{path} {enclosing(cache[path], int(line) - 1)}")
    return found


def allowed(path):
    """ALLOW's rows, split into fields."""
    with open(path) as f:
        return [line.split(maxsplit=4) for line in f
                if line.strip() and not line.startswith("#")]


def differ(what, expected, actual, allow):
    """Prints how `actual` differs from `expected`; whether it does."""
    for row in sorted(actual - expected):
        print(f"declassify: {row}: {what}, but not in {allow}", file=sys.stderr)
    for row in sorted(expected - actual):
        print(f"declassify: {row}: in {allow}, but not {what}", file=sys.stderr)
    return expected != actual


def main(args):
    parser = argparse.ArgumentParser(prog="tools/gate declassify", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sites")
    commands.add_parser("check").add_argument("allow", metavar="ALLOW")
    ran_parser = commands.add_parser("ran")
    ran_parser.add_argument("allow", metavar="ALLOW")
    ran_parser.add_argument("executed", metavar="EXECUTED")
    args = parser.parse_args(args)
    if args.command == "sites":
        for site, count in sorted(sites().items()):
            print(f"{site} {count}")
        return 0
    rows = allowed(args.allow)
    if args.command == "check":
        expected = {" ".join(row[:3]) for row in rows}
        actual = {f"{site} {count}" for site, count in sites().items()}
        failed = differ("in src/", expected, actual, args.allow)
    else:
        expected = {" ".join(row[:2]) for row in rows if row[3] == "ct"}
        failed = differ("run by ct-audit", expected, ran(args.executed), args.allow)
    if failed:
        return 1
    print(f"declassify: ok ({len(expected)} functions)")
    return 0
