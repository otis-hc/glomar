"""`declassify` call sites, by enclosing function, against ALLOW
(tools/allow/declassify.allow: `<file> <fn> <sites> <ct|-> <reason>`).

    python3 -I tools/gate declassify sites
    python3 -I tools/gate declassify check ALLOW
    python3 -I tools/gate declassify ran ALLOW EXECUTED

A site is a call of `declassify` (as `platform::ct::declassify` or
`Choice::declassify`) in src/, outside platform/ct.rs, audit/ and tests,
named by what it declassifies: the argument without `&mut`, or the method's
receiver, without whitespace. `<sites>` lists a function's names, joined by
`;` (outside brackets). `sites` prints `<file> <fn> <sites>` for each function with one;
`check` fails unless ALLOW lists exactly those, in any order. EXECUTED holds the `file:line`
records of tools/ct-audit's debug run: `ran` fails unless the functions
whose sites ran are exactly ALLOW's `ct` rows.
"""

import argparse
import os
import re
import sys

SITE = re.compile(r"\bdeclassify\(")
DOT = re.compile(r"\s*\.")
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


def balanced(text, start, step):
    """The index past the bracket group starting at `start`, walking by
    `step` (1 from an opening bracket, -1 from a closing one)."""
    depth, i = 0, start
    while 0 <= i < len(text):
        depth += step if text[i] in "([{" else -step if text[i] in ")]}" else 0
        i += step
        if depth == 0:
            break
    return i


def declassified(text, start):
    """What the call of `declassify(` at `start` declassifies."""
    if text[start - 1] != ".":
        argument = text[start + len("declassify"):balanced(text, start + len("declassify"), 1)]
        return re.sub(r"\s+", "", argument[1:-1].removeprefix("&mut "))
    # The receiver: a postfix expression, read backwards; a chain may break
    # lines before its `.`s.
    end = i = start - 1
    while i > 0:
        c = text[i - 1]
        if c.isspace() and DOT.match(text, i):
            i -= 1
        elif c in ")]":
            i = balanced(text, i - 1, -1) + 1
        elif text.startswith("::", i - 2):
            i -= 2
        elif c.isalnum() or c in "_?.":
            i -= 1
        else:
            break
    return re.sub(r"\s+", "", text[i:end])


def split_names(field):
    """A `<sites>` field's names: split at each `;` outside brackets."""
    found, depth, start = [], 0, 0
    for i, c in enumerate(field):
        depth += 1 if c in "([{" else -1 if c in ")]}" else 0
        if c == ";" and depth == 0:
            found.append(field[start:i])
            start = i + 1
    return [*found, field[start:]]


def sites():
    """`<file> <fn>` -> the names of its sites, sorted."""
    found = {}
    for path in sources():
        with open(path) as f:
            text = f.read()
        lines = text.splitlines()
        for m in SITE.finditer(text):
            line = text.count("\n", 0, m.start())
            if lines[line].lstrip().startswith("//"):
                continue
            found.setdefault(f"{path} {enclosing(lines, line)}", []).append(
                declassified(text, m.start()))
    return {site: ";".join(sorted(names)) for site, names in found.items()}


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
        for site, names in sorted(sites().items()):
            print(f"{site} {names}")
        return 0
    rows = allowed(args.allow)
    if args.command == "check":
        expected = {" ".join([*row[:2], ";".join(sorted(split_names(row[2])))]) for row in rows}
        actual = {f"{site} {names}" for site, names in sites().items()}
        failed = differ("in src/", expected, actual, args.allow)
    else:
        expected = {" ".join(row[:2]) for row in rows if row[3] == "ct"}
        failed = differ("run by ct-audit", expected, ran(args.executed), args.allow)
    if failed:
        return 1
    print(f"declassify: ok ({len(expected)} functions)")
    return 0
